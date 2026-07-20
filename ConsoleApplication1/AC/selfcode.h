#pragma once
// selfcode/remap'den uyarlandi (VMProtect ve _xor_ kaldirildi)
// NtCreateSection + SEC_NO_CHANGE ile .text section'i yeniden map'le
// -> WriteProcessMemory / VirtualProtect ile kod degistirilemez
// -> Memory dumper'lar orijinal image base'den okuyamaz

#include <windows.h>
#include <array>
#include <vector>

#pragma comment(lib, "ntdll.lib")

// --------------------------------------------------------------------------
// NT API tanimlari (winternl gerektirmez)
// --------------------------------------------------------------------------
namespace ntapi {
    typedef long NTSTATUS;

    const ULONG SEC_NO_CHANGE       = 0x00400000;
    const NTSTATUS STATUS_SUCCESS   = 0x00000000;

    typedef struct _UNICODE_STRING {
        USHORT Length; USHORT MaximumLength; PWSTR Buffer;
    } UNICODE_STRING, *PUNICODE_STRING;

    typedef struct _OBJECT_ATTRIBUTES {
        ULONG Length; HANDLE RootDirectory; PUNICODE_STRING ObjectName;
        ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
    } OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

    typedef enum _SECTION_INHERIT { ViewShare = 1, ViewUnmap = 2 } SECTION_INHERIT;

    typedef NTSTATUS(NTAPI* NtCreateSection_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef NTSTATUS(NTAPI* NtMapViewOfSection_t)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, SECTION_INHERIT, ULONG, ULONG);
    typedef NTSTATUS(NTAPI* NtUnmapViewOfSection_t)(HANDLE, PVOID);
}

// --------------------------------------------------------------------------
// PE header yardimcilari
// --------------------------------------------------------------------------
struct SC_PE_HEADER {
    PIMAGE_DOS_HEADER      dos;
    PIMAGE_NT_HEADERS      nt;
    PIMAGE_OPTIONAL_HEADER opt;
    std::vector<PIMAGE_SECTION_HEADER> sections;
};

inline bool ScFillPE(ULONG_PTR base, SC_PE_HEADER& pe) {
    pe.dos = (PIMAGE_DOS_HEADER)base;
    if (pe.dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    pe.nt  = (PIMAGE_NT_HEADERS)(base + pe.dos->e_lfanew);
    if (pe.nt->Signature != IMAGE_NT_SIGNATURE) return false;
    pe.opt = &pe.nt->OptionalHeader;
    auto* sec = IMAGE_FIRST_SECTION(pe.nt);
    for (WORD i = 0; i < pe.nt->FileHeader.NumberOfSections; i++, sec++)
        pe.sections.push_back(sec);
    return true;
}

inline PIMAGE_SECTION_HEADER ScGetSection(const SC_PE_HEADER& pe, const char* name) {
    for (auto s : pe.sections)
        if (!strncmp((char*)s->Name, name, 8)) return s;
    return nullptr;
}

// --------------------------------------------------------------------------
// Ana selfcode fonksiyonu
// Basarili olursa .text section'i SEC_NO_CHANGE ile yeniden map'ler
// --------------------------------------------------------------------------
inline void SelfCodeRemap() {
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return;

    auto NtCreate  = (ntapi::NtCreateSection_t)    GetProcAddress(hNtdll, "NtCreateSection");
    auto NtMap     = (ntapi::NtMapViewOfSection_t)  GetProcAddress(hNtdll, "NtMapViewOfSection");
    auto NtUnmap   = (ntapi::NtUnmapViewOfSection_t)GetProcAddress(hNtdll, "NtUnmapViewOfSection");
    if (!NtCreate || !NtMap || !NtUnmap) return;

    PVOID imageBase = GetModuleHandleA(nullptr);
    SC_PE_HEADER pe;
    if (!ScFillPE((ULONG_PTR)imageBase, pe)) return;

    auto* text  = ScGetSection(pe, ".text");
    auto* rdata = ScGetSection(pe, ".rdata");
    auto* data  = ScGetSection(pe, ".data");
    if (!text || !rdata || !data) return;

    // Section alignment kontrolu
    SYSTEM_INFO si; GetSystemInfo(&si);
    auto isAligned = [&](PIMAGE_SECTION_HEADER s) {
        return s->VirtualAddress % si.dwAllocationGranularity == 0;
    };
    if (!isAligned(rdata) || !isAligned(data)) return;

    DWORD imageSize = pe.opt->SizeOfImage;

    // 1. Gecici kopya al
    PVOID copyBuf = VirtualAlloc(nullptr, imageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!copyBuf) return;
    memcpy(copyBuf, imageBase, imageSize);

    // 2. Yeni section olustur (SEC_NO_CHANGE -> sonradan protect degistirilemez)
    HANDLE hSection = nullptr;
    LARGE_INTEGER maxSize = {}; maxSize.QuadPart = imageSize;
    ntapi::NTSTATUS st = NtCreate(&hSection, SECTION_ALL_ACCESS, nullptr, &maxSize,
        PAGE_EXECUTE_READWRITE, SEC_COMMIT | ntapi::SEC_NO_CHANGE, nullptr);
    if (st != ntapi::STATUS_SUCCESS) { VirtualFree(copyBuf, 0, MEM_RELEASE); return; }

    // 3. Kopya view'i map'le ve icerik kopyala
    PVOID copyView = nullptr;
    LARGE_INTEGER off = {}; SIZE_T vsz = 0;
    NtMap(hSection, (HANDLE)-1, &copyView, 0, imageSize, &off, &vsz,
        ntapi::ViewUnmap, 0, PAGE_READWRITE);
    memcpy(copyView, imageBase, imageSize);

    // 4. Orijinal image'i unmap et
    NtUnmap((HANDLE)-1, imageBase);

    // 5. .text -> PAGE_EXECUTE_READ (SEC_NO_CHANGE garantisi)
    PVOID viewBase = imageBase;
    off.QuadPart = 0;
    SIZE_T textSize = rdata->VirtualAddress;
    while (textSize % si.dwAllocationGranularity != 0) textSize++;
    NtMap(hSection, (HANDLE)-1, &viewBase, 0, 0, &off, &textSize,
        ntapi::ViewUnmap, ntapi::SEC_NO_CHANGE, PAGE_EXECUTE_READ);

    // 6. .rdata -> PAGE_READONLY
    viewBase = (PVOID)((ULONG_PTR)viewBase + textSize);
    off.QuadPart += textSize;
    SIZE_T rdataSize = data->VirtualAddress - textSize;
    while (rdataSize % si.dwAllocationGranularity != 0) rdataSize--;
    NtMap(hSection, (HANDLE)-1, &viewBase, 0, 0, &off, &rdataSize,
        ntapi::ViewUnmap, ntapi::SEC_NO_CHANGE, PAGE_READONLY);

    // 7. .data -> PAGE_READWRITE
    viewBase = (PVOID)((ULONG_PTR)viewBase + rdataSize);
    off.QuadPart += rdataSize;
    SIZE_T dataSz = 0;
    NtMap(hSection, (HANDLE)-1, &viewBase, 0, 0, &off, &dataSz,
        ntapi::ViewUnmap, ntapi::SEC_NO_CHANGE, PAGE_READWRITE);

    // Temizlik
    NtUnmap((HANDLE)-1, copyView);
    CloseHandle(hSection);
    VirtualFree(copyBuf, 0, MEM_RELEASE);
}
