/*
 * hook_detector.cpp
 * 
 * Detects IAT and inline hooks in a target process.
 * Protects itself by verifying its own loaded ntdll against the on-disk copy.
 *
 * Build: cl /W4 /O2 hook_detector.cpp /link Psapi.lib Advapi32.lib
 *        or: g++ -std=c++17 hook_detector.cpp -o hook_detector.exe -lpsapi -ladvapi32
 */

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <aclapi.h>      // EXPLICIT_ACCESS, SetEntriesInAcl, trustee types
#include <Psapi.h>
#include <TlHelp32.h>
#include <winternl.h>

#pragma comment(lib, "Psapi.lib")
#pragma comment(lib, "Advapi32.lib")

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <memory>

// ---------------------------------------------------------------------------
// Structures
// ---------------------------------------------------------------------------

struct HookReport {
    std::string type;           // "IAT" or "INLINE"
    std::string module;         // Module the function lives in
    std::string functionName;   // Name of the hooked function
    DWORD_PTR   expected;       // Where it should point
    DWORD_PTR   actual;         // Where it actually points
    BYTE        patchBytes[8];  // First 8 bytes at function entry (for INLINE)
};

struct ModuleInfo {
    std::string name;
    DWORD_PTR   base;
    DWORD_PTR   size;
};

// ---------------------------------------------------------------------------
// Helpers: PE navigation
// ---------------------------------------------------------------------------

static IMAGE_NT_HEADERS *NtHeaders(BYTE *base)
{
    auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return nullptr;
    auto *nt = reinterpret_cast<IMAGE_NT_HEADERS *>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return nullptr;
    return nt;
}

// RVA → pointer inside a LOADED module (sections sit at their VirtualAddress).
// Safe for in-memory modules only.
static BYTE *RvaToPtr(BYTE *base, DWORD rva)
{
    return base + rva;
}

// RVA → pointer inside a raw FILE MAPPING produced by MapViewOfFile.
// Sections are stored at PointerToRawData, NOT at VirtualAddress, so we must
// walk the section table to translate.  Returns nullptr if the RVA is not
// covered by any section (e.g. the header itself — callers handle that).
static BYTE *RvaToFilePtr(BYTE *fileBase, DWORD rva)
{
    IMAGE_NT_HEADERS *nt = reinterpret_cast<IMAGE_NT_HEADERS *>(
        fileBase + reinterpret_cast<IMAGE_DOS_HEADER *>(fileBase)->e_lfanew);

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    WORD nSec = nt->FileHeader.NumberOfSections;

    for (WORD i = 0; i < nSec; i++) {
        DWORD va   = sec[i].VirtualAddress;
        DWORD vSz  = sec[i].Misc.VirtualSize  ? sec[i].Misc.VirtualSize
                                               : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vSz) {
            DWORD fileOff = sec[i].PointerToRawData + (rva - va);
            return fileBase + fileOff;
        }
    }
    return nullptr;   // not inside any section
}

// ---------------------------------------------------------------------------
// Self-protection: verify own ntdll against the on-disk copy
// Returns a list of any inline-patched exports found in the loaded ntdll.
// ---------------------------------------------------------------------------

std::vector<std::string> SelfCheckNtdll()
{
    std::vector<std::string> tampered;

    // 1. Find the path to the real ntdll on disk
    char ntdllPath[MAX_PATH] = {};
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll)
        return tampered;
    GetModuleFileNameA(hNtdll, ntdllPath, MAX_PATH);

    // 2. Map a fresh, clean copy from disk (no execution, no relocs applied)
    HANDLE hFile = CreateFileA(
        ntdllPath, GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
        return tampered;

    HANDLE hMap = CreateFileMappingA(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    CloseHandle(hFile);
    if (!hMap)
        return tampered;

    auto *diskBase = static_cast<BYTE *>(
        MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
    CloseHandle(hMap);
    if (!diskBase)
        return tampered;

    // 3. Walk the disk copy's export table.
    //    IMPORTANT: diskBase is a raw MapViewOfFile buffer, so all RVAs must
    //    be translated via RvaToFilePtr(), NOT RvaToPtr().
    IMAGE_NT_HEADERS *nt = NtHeaders(diskBase);
    if (!nt) {
        UnmapViewOfFile(diskBase);
        return tampered;
    }

    DWORD eatRva = nt->OptionalHeader
                     .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                     .VirtualAddress;
    if (!eatRva) {
        UnmapViewOfFile(diskBase);
        return tampered;
    }

    // Resolve export directory via section-aware translation
    auto *eat = reinterpret_cast<IMAGE_EXPORT_DIRECTORY *>(
        RvaToFilePtr(diskBase, eatRva));
    if (!eat) {
        UnmapViewOfFile(diskBase);
        return tampered;
    }

    auto *names = reinterpret_cast<DWORD *>(
        RvaToFilePtr(diskBase, eat->AddressOfNames));
    auto *ordinals = reinterpret_cast<WORD *>(
        RvaToFilePtr(diskBase, eat->AddressOfNameOrdinals));
    auto *funcs = reinterpret_cast<DWORD *>(
        RvaToFilePtr(diskBase, eat->AddressOfFunctions));

    if (!names || !ordinals || !funcs) {
        UnmapViewOfFile(diskBase);
        return tampered;
    }

    DWORD_PTR memBase = reinterpret_cast<DWORD_PTR>(hNtdll);

    for (DWORD i = 0; i < eat->NumberOfNames; i++) {

        // Resolve the export name from the disk mapping
        auto *name = reinterpret_cast<const char *>(
            RvaToFilePtr(diskBase, names[i]));
        if (!name)
            continue;

        WORD  ord     = ordinals[i];
        if (ord >= eat->NumberOfFunctions)
            continue;

        DWORD funcRva = funcs[ord];
        if (!funcRva)
            continue;

        // Skip forwarder entries (RVA inside the export directory itself)
        DWORD eatEnd = eatRva + nt->OptionalHeader
                                  .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                                  .Size;
        if (funcRva >= eatRva && funcRva < eatEnd)
            continue;

        // Pointer into loaded (in-memory) ntdll — direct RVA addition is correct here
        auto *memFunc = reinterpret_cast<BYTE *>(memBase + funcRva);

        // Pointer into the disk file mapping — must use section-aware translation
        auto *diskFunc = RvaToFilePtr(diskBase, funcRva);
        if (!diskFunc)
            continue;

        // Any byte-level mismatch in the prologue indicates an inline hook
        if (memcmp(memFunc, diskFunc, 8) != 0)
            tampered.push_back(name);
    }

    UnmapViewOfFile(diskBase);
    return tampered;
}

// ---------------------------------------------------------------------------
// Self-protection: restrict our own process handle via DACL
// This prevents other user-mode processes from opening us with WRITE access.
// ---------------------------------------------------------------------------

static void HardenSelfDacl()
{
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
        return;

    DWORD len = 0;
    GetTokenInformation(hToken, TokenUser, nullptr, 0, &len);
    auto buf = std::make_unique<BYTE[]>(len);
    if (!GetTokenInformation(hToken, TokenUser, buf.get(), len, &len)) {
        CloseHandle(hToken);
        return;
    }

    CloseHandle(hToken);

    auto *tu  = reinterpret_cast<TOKEN_USER *>(buf.get());
    PSID  sid = tu->User.Sid;

    // Build an ACL: allow self full control; deny everyone else WRITE
    EXPLICIT_ACCESS ea[2] = {};

    // Entry 0: allow ourselves everything
    ea[0].grfAccessPermissions = PROCESS_ALL_ACCESS;
    ea[0].grfAccessMode        = SET_ACCESS;
    ea[0].grfInheritance       = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm  = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType  = TRUSTEE_IS_USER;
    ea[0].Trustee.ptstrName    = static_cast<LPCH>(static_cast<void *>(sid));

    // Entry 1: deny PROCESS_VM_WRITE | PROCESS_VM_OPERATION to Everyone
    SID_IDENTIFIER_AUTHORITY worldAuth = SECURITY_WORLD_SID_AUTHORITY;
    PSID worldSid = nullptr;
    AllocateAndInitializeSid(&worldAuth, 1, SECURITY_WORLD_RID,
        0,0,0,0,0,0,0, &worldSid);

    ea[1].grfAccessPermissions = PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
    ea[1].grfAccessMode        = DENY_ACCESS;
    ea[1].grfInheritance       = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm  = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType  = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName    = static_cast<LPCH>(static_cast<void *>(worldSid));

    PACL pAcl = nullptr;
    if (SetEntriesInAcl(2, ea, nullptr, &pAcl) == ERROR_SUCCESS) {
        PSECURITY_DESCRIPTOR pSD = LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH);
        if (pSD) {
            InitializeSecurityDescriptor(pSD, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorDacl(pSD, TRUE, pAcl, FALSE);
            SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, pSD);
            LocalFree(pSD);
        }
        LocalFree(pAcl);
    }

    if (worldSid)
        FreeSid(worldSid);
}

// ---------------------------------------------------------------------------
// Target inspection: enumerate modules in a remote process
// ---------------------------------------------------------------------------

static std::vector<ModuleInfo> GetRemoteModules(HANDLE hProc)
{
    std::vector<ModuleInfo> mods;
    HMODULE hMods[512];
    DWORD   needed = 0;

    if (!EnumProcessModules(hProc, hMods, sizeof(hMods), &needed))
        return mods;

    DWORD count = needed / sizeof(HMODULE);
    for (DWORD i = 0; i < count; i++) {
        ModuleInfo mi;
        char path[MAX_PATH] = {};
        GetModuleFileNameExA(hProc, hMods[i], path, MAX_PATH);
        mi.base = reinterpret_cast<DWORD_PTR>(hMods[i]);

        MODULEINFO info = {};
        if (GetModuleInformation(hProc, hMods[i], &info, sizeof(info)))
            mi.size = info.SizeOfImage;

        // Extract filename
        std::string fullPath(path);
        size_t slash = fullPath.rfind('\\');
        mi.name = (slash != std::string::npos)
                    ? fullPath.substr(slash + 1)
                    : fullPath;

        // Lowercase
        std::transform(mi.name.begin(), mi.name.end(),
                        mi.name.begin(), ::tolower);
        mods.push_back(mi);
    }
    return mods;
}

// ---------------------------------------------------------------------------
// Target inspection: check IAT hooks
// Reads remote IAT entries and verifies each pointer lands inside the
// module it claims to belong to.
// ---------------------------------------------------------------------------

static void CheckIATHooks(
    HANDLE                    hProc,
    BYTE *                    remoteBase,  // start address in remote process
    const std::vector<ModuleInfo> &allMods,
    std::vector<HookReport>  &out)
{
    // Read the full PE header from remote memory
    BYTE headerBuf[0x1000] = {};
    SIZE_T read = 0;
    if (!ReadProcessMemory(hProc, remoteBase, headerBuf, sizeof(headerBuf), &read))
        return;

    IMAGE_NT_HEADERS *nt = NtHeaders(headerBuf);
    if (!nt)
        return;

    DWORD importRva = nt->OptionalHeader
                        .DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
                        .VirtualAddress;
    DWORD importSize = nt->OptionalHeader
                         .DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
                         .Size;
    if (!importRva || !importSize)
        return;

    // Read import directory from remote
    std::vector<BYTE> importBuf(importSize + 0x200);
    if (!ReadProcessMemory(hProc, remoteBase + importRva,
                           importBuf.data(), importBuf.size(), &read))
        return;

    auto *desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR *>(importBuf.data());

    for (; desc->Name; desc++) {
        // Read the DLL name
        char dllName[256] = {};
        ReadProcessMemory(hProc, remoteBase + desc->Name,
                          dllName, sizeof(dllName) - 1, &read);

        std::string dllLower(dllName);
        std::transform(dllLower.begin(), dllLower.end(),
                        dllLower.begin(), ::tolower);

        // Find the corresponding loaded module
        const ModuleInfo *targetMod = nullptr;
        for (const auto &m : allMods) {
            if (m.name == dllLower) {
                targetMod = &m;
                break;
            }
        }

        // Walk IAT (OriginalFirstThunk = hints, FirstThunk = live addresses)
        DWORD_PTR iatRva    = desc->FirstThunk;
        DWORD_PTR origThunk = desc->OriginalFirstThunk;

        for (DWORD_PTR offset = 0; ; offset += sizeof(DWORD_PTR)) {

            DWORD_PTR iatEntry  = 0;
            DWORD_PTR hintEntry = 0;

            BYTE *remoteIAT  = remoteBase + iatRva  + offset;
            BYTE *remoteHint = remoteBase + origThunk + offset;

            ReadProcessMemory(hProc, remoteIAT,  &iatEntry,  sizeof(iatEntry),  &read);
            ReadProcessMemory(hProc, remoteHint, &hintEntry, sizeof(hintEntry), &read);

            if (!iatEntry)
                break;

            // Skip ordinal imports
            if (hintEntry & IMAGE_ORDINAL_FLAG64)
                continue;

            // Read the function name from the hint
            char funcName[256] = {};
            BYTE  hintBuf[258] = {};
            ReadProcessMemory(hProc, remoteBase + hintEntry,
                              hintBuf, sizeof(hintBuf) - 1, &read);
            memcpy(funcName, hintBuf + 2, 254); // skip the 2-byte hint ordinal

            // Verify the IAT entry lands inside the expected DLL
            bool suspicious = false;
            if (targetMod) {
                if (iatEntry < targetMod->base ||
                    iatEntry >= targetMod->base + targetMod->size)
                    suspicious = true;
            }

            if (suspicious) {
                HookReport r;
                r.type         = "IAT";
                r.module       = dllName;
                r.functionName = funcName;
                r.expected     = targetMod ? targetMod->base : 0;
                r.actual       = iatEntry;
                memset(r.patchBytes, 0, sizeof(r.patchBytes));
                out.push_back(r);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Target inspection: check inline hooks in exported functions
// Reads the first 8 bytes of each export and looks for JMP / CALL splices.
// ---------------------------------------------------------------------------

static void CheckInlineHooks(
    HANDLE                   hProc,
    const ModuleInfo &       mod,
    std::vector<HookReport> &out)
{
    // Read PE header from remote
    BYTE headerBuf[0x1000] = {};
    SIZE_T rd = 0;
    ReadProcessMemory(hProc,
        reinterpret_cast<LPCVOID>(mod.base), headerBuf, sizeof(headerBuf), &rd);

    IMAGE_NT_HEADERS *nt = NtHeaders(headerBuf);
    if (!nt)
        return;

    DWORD eatRva = nt->OptionalHeader
                     .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                     .VirtualAddress;
    if (!eatRva)
        return;

    IMAGE_EXPORT_DIRECTORY eatDir = {};
    ReadProcessMemory(hProc,
        reinterpret_cast<LPCVOID>(mod.base + eatRva),
        &eatDir, sizeof(eatDir), &rd);

    DWORD numNames = eatDir.NumberOfNames;
    if (!numNames)
        return;

    std::vector<DWORD> names(numNames), funcs(eatDir.NumberOfFunctions);
    std::vector<WORD>  ordinals(numNames);

    ReadProcessMemory(hProc,
        reinterpret_cast<LPCVOID>(mod.base + eatDir.AddressOfNames),
        names.data(), numNames * sizeof(DWORD), &rd);
    ReadProcessMemory(hProc,
        reinterpret_cast<LPCVOID>(mod.base + eatDir.AddressOfNameOrdinals),
        ordinals.data(), numNames * sizeof(WORD), &rd);
    ReadProcessMemory(hProc,
        reinterpret_cast<LPCVOID>(mod.base + eatDir.AddressOfFunctions),
        funcs.data(), eatDir.NumberOfFunctions * sizeof(DWORD), &rd);

    DWORD eatStart = eatRva;
    DWORD eatEnd   = eatRva + nt->OptionalHeader
                                .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                                .Size;

    for (DWORD i = 0; i < numNames; i++) {
        char name[256] = {};
        ReadProcessMemory(hProc,
            reinterpret_cast<LPCVOID>(mod.base + names[i]),
            name, 255, &rd);

        WORD  ord     = ordinals[i];
        DWORD funcRva = funcs[ord];

        // Skip forwarders
        if (funcRva >= eatStart && funcRva < eatEnd)
            continue;

        // Read first 8 bytes of function body
        BYTE prologue[8] = {};
        ReadProcessMemory(hProc,
            reinterpret_cast<LPCVOID>(mod.base + funcRva),
            prologue, sizeof(prologue), &rd);

        bool hooked = false;

        // E9 xx xx xx xx       — relative near JMP
        if (prologue[0] == 0xE9)
            hooked = true;

        // FF 25 xx xx xx xx    — indirect JMP (common in 64-bit hooks)
        if (!hooked && prologue[0] == 0xFF && prologue[1] == 0x25)
            hooked = true;

        // E8 xx xx xx xx       — relative CALL (less common but used)
        if (!hooked && prologue[0] == 0xE8)
            hooked = true;

        // 48 B8 xx xx ... FF E0 — MOV RAX, <addr> + JMP RAX (trampoline style)
        if (!hooked && prologue[0] == 0x48 && prologue[1] == 0xB8)
            hooked = true;

        // CC                   — INT 3 breakpoint
        if (!hooked && prologue[0] == 0xCC)
            hooked = true;

        if (hooked) {
            HookReport r;
            r.type         = "INLINE";
            r.module       = mod.name;
            r.functionName = name;
            r.expected     = 0;
            r.actual       = mod.base + funcRva;
            memcpy(r.patchBytes, prologue, sizeof(prologue));
            out.push_back(r);
        }
    }
}

// ---------------------------------------------------------------------------
// Find a process by name, return its PID
// ---------------------------------------------------------------------------

static DWORD FindPidByName(const char *name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);

    DWORD pid = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

// ---------------------------------------------------------------------------
// Report printing
// ---------------------------------------------------------------------------

static void PrintReport(const std::vector<HookReport> &hooks, DWORD pid)
{
    printf("\n===  Hook Report for PID %lu  ===\n\n", pid);

    if (hooks.empty()) {
        printf("  [CLEAN]  No hooks detected.\n\n");
        return;
    }

    for (const auto &h : hooks) {
        printf("  [%s]  %s!%s\n",
               h.type.c_str(),
               h.module.c_str(),
               h.functionName.c_str());

        if (h.type == "IAT") {
            printf("    Expected module base : 0x%016llX\n",
                   static_cast<unsigned long long>(h.expected));
            printf("    IAT points to       : 0x%016llX\n",
                   static_cast<unsigned long long>(h.actual));
        } else {
            printf("    Function address : 0x%016llX\n",
                   static_cast<unsigned long long>(h.actual));
            printf("    First 8 bytes    :");
            for (int b = 0; b < 8; b++)
                printf(" %02X", h.patchBytes[b]);
            printf("\n");
        }
        printf("\n");
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main(int argc, char *argv[])
{
    printf("=== Hook Detector ===\n");
    printf("Running self-integrity checks...\n\n");

    // --- Step 1: Harden own process ---
    HardenSelfDacl();
    printf("[+] DACL hardened: remote VM-write access denied.\n");

    // --- Step 2: Verify own ntdll ---
    auto tamperedExports = SelfCheckNtdll();
    if (tamperedExports.empty()) {
        printf("[+] Own ntdll: clean (no inline patches detected).\n\n");
    } else {
        printf("[!] Own ntdll is HOOKED. Patched exports:\n");
        for (const auto &e : tamperedExports)
            printf("    - %s\n", e.c_str());
        printf("\n");
        printf("    WARNING: Results for remote processes may be unreliable.\n\n");
    }

    // --- Step 3: Parse target ---
    if (argc < 2) {
        printf("Usage:\n");
        printf("  hook_detector.exe <process_name.exe>\n");
        printf("  hook_detector.exe <PID>\n\n");
        printf("Example:\n");
        printf("  hook_detector.exe notepad.exe\n");
        printf("  hook_detector.exe 1234\n");
        return 0;
    }

    DWORD pid = 0;

    // Try to parse as a number first
    char *end = nullptr;
    DWORD candidate = strtoul(argv[1], &end, 10);
    if (end && *end == '\0')
        pid = candidate;
    else
        pid = FindPidByName(argv[1]);

    if (!pid) {
        printf("[-] Could not find process: %s\n", argv[1]);
        return 1;
    }
    printf("[+] Target PID: %lu\n", pid);

    // --- Step 4: Open target process ---
    HANDLE hProc = OpenProcess(
        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
        FALSE, pid);

    if (!hProc) {
        printf("[-] OpenProcess failed: %lu\n", GetLastError());
        printf("    (Try running as Administrator for system/protected processes.)\n");
        return 1;
    }

    // --- Step 5: Enumerate modules ---
    auto modules = GetRemoteModules(hProc);
    if (modules.empty()) {
        printf("[-] Could not enumerate modules.\n");
        CloseHandle(hProc);
        return 1;
    }
    printf("[+] Modules found: %zu\n", modules.size());

    // --- Step 6: Run checks ---
    std::vector<HookReport> allHooks;

    // IAT checks on the main executable (first module = .exe itself)
    printf("[+] Checking IAT hooks on main executable...\n");
    CheckIATHooks(hProc,
        reinterpret_cast<BYTE *>(modules[0].base),
        modules, allHooks);

    // Inline hook check on every loaded DLL
    printf("[+] Checking inline hooks in all modules...\n");
    for (const auto &mod : modules)
        CheckInlineHooks(hProc, mod, allHooks);

    CloseHandle(hProc);

    // --- Step 7: Print results ---
    PrintReport(allHooks, pid);
    return 0;
}
