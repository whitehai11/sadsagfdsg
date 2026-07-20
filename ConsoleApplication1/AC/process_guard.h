#pragma once
#include <windows.h>
#include <psapi.h>
#include <string>
#include <atomic>
#include <thread>
#include <chrono>

#pragma comment(lib, "psapi.lib")

#include "xor_str.h"

extern std::atomic<bool>     g_running;
extern std::atomic<uint32_t> g_run_guard;
extern uint32_t              g_crc32_baseline;
extern void                  ReportViolation(const std::string& reason);
extern uint32_t              CRC32TextSection();
extern void                  _guard_check();

// --------------------------------------------------------------------------
// Process ismine gore ara (EnumProcesses + GetModuleBaseNameA)
// --------------------------------------------------------------------------
inline bool FindProcessByName(const std::string& name) {
    DWORD pids[1024]; DWORD needed;
    if (!EnumProcesses(pids, sizeof(pids), &needed)) return false;
    DWORD count = needed / sizeof(DWORD);
    for (DWORD i = 0; i < count; i++) {
        if (!pids[i]) continue;
        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pids[i]);
        if (!h) continue;
        char exeName[MAX_PATH] = {};
        GetModuleBaseNameA(h, nullptr, exeName, MAX_PATH);
        CloseHandle(h);
        std::string en(exeName);
        for (auto& c : en) c = (char)tolower((unsigned char)c);
        std::string nm = name;
        for (auto& c : nm) c = (char)tolower((unsigned char)c);
        if (en == nm) return true;
    }
    return false;
}

// --------------------------------------------------------------------------
// Procesi ismine gore kill et (CREATE_NO_WINDOW ile sessiz)
// --------------------------------------------------------------------------
inline void KillProcessByName(const std::string& name) {
    std::string cmd = "taskkill /f /im " + name + " >nul 2>&1";
    STARTUPINFOA si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (CreateProcessA(nullptr, (LPSTR)cmd.c_str(), nullptr, nullptr,
        FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 1000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

// --------------------------------------------------------------------------
// Baslangicta tehlikeli araclari kill et
// emunewloader kill_process() muadili
// --------------------------------------------------------------------------
inline void KillBadProcessesOnStart() {
    KillProcessByName(OBF("HTTPDebuggerUI.exe"));
    KillProcessByName(OBF("HTTPDebuggerSvc.exe"));
    KillProcessByName(OBF("x64dbg.exe"));
    KillProcessByName(OBF("ollydbg.exe"));
    KillProcessByName(OBF("processhacker.exe"));
    KillProcessByName(OBF("wireshark.exe"));
    KillProcessByName(OBF("fiddler.exe"));
    KillProcessByName(OBF("fiddlereverywhere.exe"));
}

// --------------------------------------------------------------------------
// Surekli izleme thread'i:
//   - Process blacklist (emunewloader process_window() muadili)
//   - Window title blacklist
//   - CRC32 .text integrity (her 12s)
// --------------------------------------------------------------------------
inline void ProcessWindowWatchThread() {
    while (g_running.load()) {
        _guard_check();
        std::this_thread::sleep_for(std::chrono::milliseconds(4000));
        if (!g_running.load()) break;
        _guard_check();

        // --- Process isimleri (OBF ile gizli) ---
        const std::string procs[] = {
            OBF("x64dbg.exe"),        OBF("x32dbg.exe"),
            OBF("ollydbg.exe"),       OBF("idaq.exe"),
            OBF("idaq64.exe"),        OBF("ida64.exe"),
            OBF("cheatengine-x86_64.exe"), OBF("cheatengine-i386.exe"),
            OBF("processhacker.exe"), OBF("procmon.exe"),
            OBF("procmon64.exe"),     OBF("wireshark.exe"),
            OBF("fiddler.exe"),       OBF("fiddlereverywhere.exe"),
            OBF("httpdebuggerui.exe"),OBF("httpdebuggersvr.exe"),
            OBF("ksdumper.exe"),      OBF("ksdumperclient.exe"),
            OBF("xenos64.exe"),       OBF("xenos.exe"),
            OBF("scyllahide.exe"),    OBF("pe-bear.exe"),
            OBF("lordpe.exe"),        OBF("reshacker.exe"),
            OBF("dnspy.exe"),         OBF("ilspy.exe"),
            OBF("dotpeek.exe"),       OBF("dumper.exe"),
        };
        for (const auto& p : procs) {
            if (FindProcessByName(p)) {
                ReportViolation("blacklisted_tool:" + p);
                return;
            }
        }

        // --- Pencere basliklarindan tespit ---
        const std::string windows[] = {
            OBF("IDA: Quick start"), OBF("IDA Pro"),
            OBF("x64dbg"),           OBF("OllyDbg"),
            OBF("Memory Viewer"),    OBF("Process List"),
            OBF("KsDumper"),         OBF("HTTP Debugger"),
            OBF("Fiddler Everywhere"),OBF("Fiddler Classic"),
            OBF("Cheat Engine"),     OBF("Process Hacker"),
            OBF("ScyllaHide"),       OBF("PE-bear"),
            OBF("Scylla"),
        };
        for (const auto& w : windows) {
            if (FindWindowA(nullptr, w.c_str())) {
                ReportViolation("blacklisted_window:" + w);
                return;
            }
        }

        // --- CRC32 .text integrity (her 3 tick = 12s) ---
        static int crc_tick = 0;
        if (++crc_tick >= 3 && g_crc32_baseline != 0) {
            crc_tick = 0;
            if (CRC32TextSection() != g_crc32_baseline)
                ReportViolation("memory_crc_mismatch");
        }
    }
}
