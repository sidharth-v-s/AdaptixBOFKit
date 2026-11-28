/*
 * AdaptixBOFKit - low-noise process / PEB helpers.
 *
 * Everything here avoids CreateToolhelp32Snapshot unless a module list is
 * needed: processes come from NtQuerySystemInformation and per-process data
 * comes from a PEB read, which is what the "hunt" style BOFs want.
 */
#ifndef ADAPTIX_PROCHUNT_H
#define ADAPTIX_PROCHUNT_H

#include <windows.h>
#include "bofdefs.h"
#include "helpers.h"

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

/* Minimal x64 structures; winternl.h clashes with bofdefs.h handle types. */
typedef struct {
    NTSTATUS ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} BOF_PBI;

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER Reserved[3];
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
} BOF_SPI;

typedef struct {
    DWORD pid;
    DWORD ppid;
    DWORD threads;
    DWORD session;
    char  image[260];
} bof_proc_entry;

typedef int (*bof_proc_cb)(const bof_proc_entry *pe, void *ctx);

/* Enumerate processes through NtQuerySystemInformation(SystemProcessInformation).
 * Returns 0 on success, -1 on failure. */
static inline int bof_enum_processes(bof_proc_cb cb, void *ctx)
{
    ULONG size = 1 << 20;
    BYTE *buf = NULL;
    NTSTATUS st = STATUS_INFO_LENGTH_MISMATCH;
    ULONG need = 0;
    int guard;

    for (guard = 0; guard < 8; guard++) {
        buf = (BYTE *)KERNEL32$VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE,
                                            PAGE_READWRITE);
        if (!buf) return -1;
        need = 0;
        st = NTDLL$NtQuerySystemInformation(5 /* SystemProcessInformation */,
                                            buf, size, &need);
        if (st != STATUS_INFO_LENGTH_MISMATCH) break;
        KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
        buf = NULL;
        if (need > size) size = need + 0x10000;
        else size += 0x10000;
    }
    if (st < 0 || !buf) {
        if (buf) KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
        return -1;
    }

    {
        BOF_SPI *spi = (BOF_SPI *)buf;
        for (;;) {
            bof_proc_entry pe;
            bof_memzero(&pe, sizeof(pe));
            pe.pid = (DWORD)(ULONG_PTR)spi->UniqueProcessId;
            pe.ppid = (DWORD)(ULONG_PTR)spi->InheritedFromUniqueProcessId;
            pe.threads = spi->NumberOfThreads;
            pe.session = spi->SessionId;
            if (spi->ImageName.Buffer && spi->ImageName.Length) {
                int n = spi->ImageName.Length / 2;
                if (n > 255) n = 255;
                {
                    wchar_t w[260];
                    int i;
                    for (i = 0; i < n; i++) w[i] = spi->ImageName.Buffer[i];
                    w[n] = 0;
                    bof_w2a(w, pe.image, sizeof(pe.image));
                }
            }
            if (!pe.image[0]) bof_strcpy(pe.image, "?");
            if (cb && cb(&pe, ctx) != 0) break;
            if (!spi->NextEntryOffset) break;
            spi = (BOF_SPI *)((BYTE *)spi + spi->NextEntryOffset);
        }
    }

    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
    return 0;
}

/* Read target-process memory. Returns bytes read or -1. */
static inline int bof_read_proc(HANDLE hp, unsigned long long addr,
                                void *out, DWORD len)
{
    SIZE_T got = 0;
    if (!KERNEL32$ReadProcessMemory(hp, (LPCVOID)(ULONG_PTR)addr, out, len, &got))
        return -1;
    return (int)got;
}

/* PEB -> ProcessParameters on x64 (PEB+0x20, parameters read by caller). */
static inline int bof_proc_peb(HANDLE hp, unsigned long long *peb,
                               unsigned long long *params)
{
    BOF_PBI pbi;
    DWORD got = 0;
    NTSTATUS st;

    bof_memzero(&pbi, sizeof(pbi));
    st = NTDLL$NtQueryInformationProcess(hp, 0 /* ProcessBasicInformation */,
                                         &pbi, sizeof(pbi), &got);
    if (st < 0 || !pbi.PebBaseAddress) return -1;
    *peb = (unsigned long long)(ULONG_PTR)pbi.PebBaseAddress;
    if (params) {
        unsigned long long pp = 0;
        if (bof_read_proc(hp, *peb + 0x20, &pp, sizeof(pp)) != (int)sizeof(pp))
            return -1;
        *params = pp;
    }
    return 0;
}

/* Read a UNICODE_STRING located at params+off, converting to UTF-8. */
static inline int bof_proc_ustring(HANDLE hp, unsigned long long params,
                                   DWORD off, char *out, int outsz)
{
    struct { USHORT len; USHORT max; unsigned long long buf; } us;
    wchar_t *w;
    int chars, n;

    out[0] = 0;
    if (bof_read_proc(hp, params + off, &us, sizeof(us)) != (int)sizeof(us))
        return -1;
    if (!us.buf || !us.len) return -1;
    chars = us.len / 2;
    if (chars > 2047) chars = 2047;
    w = (wchar_t *)KERNEL32$VirtualAlloc(NULL, (chars + 1) * 2,
                                         MEM_COMMIT | MEM_RESERVE,
                                         PAGE_READWRITE);
    if (!w) return -1;
    if (bof_read_proc(hp, us.buf, w, chars * 2) != chars * 2) {
        KERNEL32$VirtualFree(w, 0, MEM_RELEASE);
        return -1;
    }
    w[chars] = 0;
    n = bof_w2a(w, out, outsz);
    KERNEL32$VirtualFree(w, 0, MEM_RELEASE);
    return n;
}

/* params+0x60 ImagePathName, +0x70 CommandLine, +0x80 Environment on x64. */
static inline int bof_proc_image(HANDLE hp, unsigned long long params,
                                 char *out, int outsz)
{
    return bof_proc_ustring(hp, params, 0x60, out, outsz);
}

static inline int bof_proc_cmdline(HANDLE hp, unsigned long long params,
                                   char *out, int outsz)
{
    return bof_proc_ustring(hp, params, 0x70, out, outsz);
}

/* Read the environment block of a target process into a heap buffer.
 * Caller frees with VirtualFree. Returns byte count (UTF-16 bytes) or -1. */
static inline int bof_proc_envw(HANDLE hp, unsigned long long params,
                                wchar_t **out)
{
    struct { USHORT len; USHORT max; unsigned long long buf; } us;
    wchar_t *w;
    int chars;

    *out = NULL;
    if (bof_read_proc(hp, params + 0x80, &us, sizeof(us)) != (int)sizeof(us))
        return -1;
    if (!us.buf || !us.max) return -1;
    chars = us.max / 2;
    if (chars > 32767) chars = 32767;
    w = (wchar_t *)KERNEL32$VirtualAlloc(NULL, (chars + 2) * 2,
                                         MEM_COMMIT | MEM_RESERVE,
                                         PAGE_READWRITE);
    if (!w) return -1;
    if (bof_read_proc(hp, us.buf, w, chars * 2) <= 0) {
        KERNEL32$VirtualFree(w, 0, MEM_RELEASE);
        return -1;
    }
    w[chars] = 0;
    w[chars + 1] = 0;
    *out = w;
    return chars * 2;
}

/* Walk the PEB loader list and print modules. Returns count or -1. */
static inline int bof_proc_modules(HANDLE hp, unsigned long long peb,
                                   void (*emit)(const char *name,
                                                unsigned long long base,
                                                unsigned int size,
                                                void *ctx),
                                   void *ctx)
{
    unsigned long long ldr = 0, head = 0, cur = 0;
    int count = 0, guard;

    if (bof_read_proc(hp, peb + 0x18, &ldr, sizeof(ldr)) != (int)sizeof(ldr))
        return -1;
    if (!ldr) return -1;
    head = ldr + 0x10; /* InMemoryOrderModuleList */
    if (bof_read_proc(hp, head, &cur, sizeof(cur)) != (int)sizeof(cur))
        return -1;

    for (guard = 0; guard < 1024 && cur && cur != head; guard++) {
        unsigned long long entry = cur - 0x10;
        unsigned long long base = 0;
        unsigned int size = 0;
        char name[512];
        char link[16];

        bof_read_proc(hp, entry + 0x30, &base, sizeof(base));
        bof_read_proc(hp, entry + 0x40, &size, sizeof(size));
        name[0] = 0;
        bof_proc_ustring(hp, entry, 0x48, name, sizeof(name));
        if (emit) emit(name, base, size, ctx);
        count++;
        if (bof_read_proc(hp, cur, link, sizeof(link)) != (int)sizeof(link))
            break;
        bof_memcpy(&cur, link, sizeof(cur));
    }
    return count;
}

static inline const char *bof_integrity_name(HANDLE tok)
{
    BYTE buf[256];
    DWORD need = 0;
    TOKEN_MANDATORY_LABEL *tml;
    DWORD rid = 0;
    PUCHAR cnt;

    if (!ADVAPI32$GetTokenInformation(tok, TokenIntegrityLevel, buf,
                                      sizeof(buf), &need))
        return "?";
    tml = (TOKEN_MANDATORY_LABEL *)buf;
    cnt = ADVAPI32$GetSidSubAuthorityCount(tml->Label.Sid);
    if (cnt && *cnt > 0)
        rid = *ADVAPI32$GetSidSubAuthority(tml->Label.Sid, *cnt - 1);

    switch (rid) {
    case 0x0000: return "UNTRUSTED";
    case 0x1000: return "LOW";
    case 0x2000: return "MEDIUM";
    case 0x2100: return "MEDIUM+";
    case 0x3000: return "HIGH";
    case 0x4000: return "SYSTEM";
    case 0x5000: return "PROTECTED";
    }
    return "?";
}

/* Directory writability probe (creates a temporary file). */
static inline int bof_dir_writable(const char *dir)
{
    char test[1024];
    HANDLE h;

    if (!dir || !dir[0]) return 0;
    bof_strncpy(test, dir, sizeof(test));
    bof_trim(test);
    {
        int n = bof_strlen(test);
        while (n > 0 && (test[n - 1] == '\\' || test[n - 1] == '/')) test[--n] = 0;
    }
    if (!test[0]) return 0;
    bof_strncat(test, "\\__bofwtest.tmp", sizeof(test) - bof_strlen(test) - 1);
    h = KERNEL32$CreateFileA(test, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
                             NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    KERNEL32$CloseHandle(h);
    return 1;
}

#endif /* ADAPTIX_PROCHUNT_H */
