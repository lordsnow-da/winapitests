#pragma once

#include <Windows.h>
#include <string>
#include <vector>

struct HookReport
{
    std::string functionName;
    void* functionAddress;
    bool suspicious;
    std::string description;
};

namespace HookDetector
{
    bool InspectFunction(
        const char* functionName,
        void* functionAddress,
        HookReport& report
    );

    std::vector<HookReport> InspectModule(
        HMODULE module
    );

    void PrintReport(
        const std::vector<HookReport>& reports
    );
}