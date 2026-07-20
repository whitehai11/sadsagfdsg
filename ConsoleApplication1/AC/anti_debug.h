#pragma once
#include <windows.h>
#include <intrin.h>
#include <vector>
#include <cstdint>

// SHA256Vec forward declaration (TESTLOADER.cpp icerisinde tanimli)
extern std::vector<uint8_t> SHA256Vec(const std::vector<uint8_t>& data);

// --------------------------------------------------------------------------
// Thread'i debugger'dan gizle (NtSetInformationThread)
// --------------------------------------------------------------------------
inline void HideThreadFromDebugger() {
    typedef NTSTATUS(NTAPI* pNtSIT)(HANDLE, ULONG, PVOID, ULONG);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return;
    auto fn = (pNtSIT)GetProcAddress(ntdll, "NtSetInformationThread");
    if (fn) fn(GetCurrentThread(), 0x11 /*ThreadHideFromDebugger*/, nullptr, 0);
}

// --------------------------------------------------------------------------
// NtQueryInformationProcess -> ProcessDebugPort
// --------------------------------------------------------------------------
inline bool IsDebugPortActive() {
    typedef LONG(NTAPI* pNtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return false;
    auto fn = (pNtQIP)GetProcAddress(ntdll, "NtQueryInformationProcess");
    if (!fn) return false;
    HANDLE dbgPort = nullptr;
    LONG st = fn(GetCurrentProcess(), 7 /*ProcessDebugPort*/, &dbgPort, sizeof(dbgPort), nullptr);
    return (st >= 0) && dbgPort != nullptr;
}

// --------------------------------------------------------------------------
// Hardware breakpoint tespiti (Debug Registers DR0-DR3)
// --------------------------------------------------------------------------
inline bool IsHardwareBreakpointSet() {
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) return false;
    return (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3);
}

// --------------------------------------------------------------------------
// RDTSC timing anti-debug (debugger altinda cok yavaslar)
// --------------------------------------------------------------------------
inline bool IsSlowExecution() {
    unsigned __int64 t1 = __rdtsc();
    volatile int x = 0;
    for (int i = 0; i < 100; i++) x += i;
    unsigned __int64 t2 = __rdtsc();
    return (t2 - t1) > 2000000ULL;
}

// --------------------------------------------------------------------------
// OutputDebugString trick (debugger yoksa LastError degismez)
// --------------------------------------------------------------------------
inline bool IsDebuggerViaODS() {
    SetLastError(0);
    OutputDebugStringA("x");
    return GetLastError() != 0;
}

// --------------------------------------------------------------------------
// Tum anti-debug yontemlerini birlestir
// --------------------------------------------------------------------------
inline bool IsDebuggerDetectedFull() {
    if (IsDebuggerPresent()) return true;

    BOOL remote = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    if (remote) return true;

    if (IsDebugPortActive())       return true;
    if (IsHardwareBreakpointSet()) return true;
    if (IsDebuggerViaODS())        return true;

    // NtGlobalFlag via PEB (x64 offset 0xBC)
    __try {
        BYTE* peb = (BYTE*)__readgsqword(0x60);
        DWORD ntGlobalFlag = *(DWORD*)(peb + 0xBC);
        if (ntGlobalFlag & 0x70) return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {}

    return false;
}

// --------------------------------------------------------------------------
// In-memory .text section SHA-256 baseline (memory patch tespiti)
// --------------------------------------------------------------------------
inline std::vector<uint8_t> ComputeTextSectionHash() {
    HMODULE hMod = GetModuleHandleA(nullptr);
    if (!hMod) return {};
    auto* dos = (IMAGE_DOS_HEADER*)hMod;
    auto* nt  = (IMAGE_NT_HEADERS*)((BYTE*)hMod + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        if (memcmp(sec->Name, ".text", 5) == 0) {
            BYTE* base = (BYTE*)hMod + sec->VirtualAddress;
            DWORD sz   = sec->Misc.VirtualSize;
            std::vector<uint8_t> data(base, base + sz);
            return SHA256Vec(data);
        }
    }
    return {};
}

// --------------------------------------------------------------------------
// Anti-dump: PEB SizeOfImage'i sisirir (raw offset, winternl gerektirmez)
// --------------------------------------------------------------------------
inline void CorruptPESize() {
    __try {
        BYTE*  peb   = (BYTE*)__readgsqword(0x60);
        BYTE*  ldr   = *(BYTE**)(peb + 0x18);    // PEB->Ldr
        BYTE*  flink = *(BYTE**)(ldr + 0x10);    // InLoadOrderModuleList.Flink
        DWORD* pSz   = (DWORD*)(flink + 0x40);   // SizeOfImage (x64 offset)
        *pSz = 0x00100000;
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
