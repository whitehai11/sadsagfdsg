#pragma once
#include <windows.h>
#include <atomic>
#include <thread>
#include <chrono>

// TESTLOADER.cpp'de tanimli — buradan extern bildirimi yapiyoruz
extern std::atomic<bool>     g_running;
extern std::atomic<uint32_t> g_run_guard;
extern void                  ReportViolation(const std::string& reason);
extern void                  _guard_check();

// --------------------------------------------------------------------------
// Integrity: emunewloader integrity_check.cpp'den uyarlandi
// SSE4.2 CRC32 kullanir (_mm_crc32_u32) - SHA256'ya ek katman
// --------------------------------------------------------------------------
#include <nmmintrin.h>

inline uint32_t CRC32TextSection() {
    HMODULE hMod = GetModuleHandleA(nullptr);
    if (!hMod) return 0;
    auto* dos = (IMAGE_DOS_HEADER*)hMod;
    auto* nt  = (IMAGE_NT_HEADERS*)((BYTE*)hMod + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        if (memcmp(sec->Name, ".text", 5) == 0) {
            auto* data = (uint8_t*)((BYTE*)hMod + sec->VirtualAddress);
            DWORD  sz  = sec->Misc.VirtualSize;
            uint32_t crc = 0;
            for (DWORD j = 0; j < sz; j++)
                crc = _mm_crc32_u32(crc, data[j]);
            return crc;
        }
    }
    return 0;
}

// --------------------------------------------------------------------------
// Anti-attach: emunewloader anti_attach.cpp'den uyarlandi
// ntdll!DbgBreakPoint + DbgUiRemoteBreakin -> 0xC3 (RET) patch'le
// Monitor thread: patch restore edilirse ReportViolation
// --------------------------------------------------------------------------
static FARPROC g_pDbgBreakPoint      = nullptr;
static FARPROC g_pDbgUiRemoteBreakin = nullptr;

inline void PatchAntiAttach() {
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return;

    g_pDbgBreakPoint      = GetProcAddress(hNtdll, "DbgBreakPoint");
    g_pDbgUiRemoteBreakin = GetProcAddress(hNtdll, "DbgUiRemoteBreakin");

    DWORD dwOld;
    if (g_pDbgBreakPoint) {
        VirtualProtect(g_pDbgBreakPoint, 1, PAGE_EXECUTE_READWRITE, &dwOld);
        *(unsigned char*)g_pDbgBreakPoint = 0xC3;
        VirtualProtect(g_pDbgBreakPoint, 1, dwOld, &dwOld);
    }
    if (g_pDbgUiRemoteBreakin) {
        VirtualProtect(g_pDbgUiRemoteBreakin, 1, PAGE_EXECUTE_READWRITE, &dwOld);
        *(unsigned char*)g_pDbgUiRemoteBreakin = 0xC3;
        VirtualProtect(g_pDbgUiRemoteBreakin, 1, dwOld, &dwOld);
    }
}

inline void AntiAttachMonitorThread() {
    while (g_running.load()) {
        _guard_check();
        std::this_thread::sleep_for(std::chrono::seconds(3));
        if (!g_running.load()) break;
        _guard_check();
        if (g_pDbgBreakPoint && *(unsigned char*)g_pDbgBreakPoint != 0xC3)
            ReportViolation("anti_attach_patch_restored");
        if (g_pDbgUiRemoteBreakin && *(unsigned char*)g_pDbgUiRemoteBreakin != 0xC3)
            ReportViolation("anti_attach_patch_restored");
    }
}
