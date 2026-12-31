/*
 * AdaptixBOFKit - in-memory ntdll parsing and runtime syscall resolution.
 *
 * Unlike pehelp.h (which parses the clean ntdll.dll file on disk), this
 * helper parses the ntdll image already mapped in the current process.  The
 * export directory gives the address of each Nt* stub, and the syscall
 * number is decoded from the in-memory stub:
 *
 *     4c 8b d1             mov r10, rcx
 *     b8 <ssn:32>          mov eax, <ssn>
 *
 * If the stub prologue has been hooked, neighboring stubs are scanned at the
 * usual 0x20-byte stride (the Halo's Gate / Tartarus Gate approach).  On a
 * normal Windows image neighboring stubs are ordered with the syscall table,
 * so the target SSN is adjusted by the signed neighbor distance.
 */
#ifndef ADAPTIX_SYSCALLHELP_H
#define ADAPTIX_SYSCALLHELP_H

#include <windows.h>
#include "bofdefs.h"
#include "helpers.h"

typedef struct _BOF_MEM_PE {
    unsigned char *base;
    DWORD size;
    DWORD headers_size;
    WORD nsec;
    DWORD exp_rva;
    DWORD exp_size;
    IMAGE_SECTION_HEADER *sec;
} BOF_MEM_PE;

typedef struct _BOF_SSN_INFO {
    DWORD ssn;
    int   method;      /* 0 = direct, 1 = neighbor at higher address, -1 = lower */
    int   delta;       /* signed distance in stubs (neighbor - target) */
    DWORD stub_rva;
    unsigned char prologue[8];
    int   have_prologue;
} BOF_SSN_INFO;

static inline int bof_mempe_init(BOF_MEM_PE *p, HMODULE mod)
{
    unsigned char *b;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    DWORD lfanew;

    if (!p) return -1;
    bof_memzero(p, sizeof(*p));
    if (!mod) return -1;
    b = (unsigned char *)mod;
    if (b[0] != 'M' || b[1] != 'Z') return -1;
    lfanew = *(const DWORD *)(b + 0x3c);
    if (lfanew < 0x40 || lfanew > 0x1000000) return -1;
    dos = (IMAGE_DOS_HEADER *)b;
    nt = (IMAGE_NT_HEADERS64 *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return -1;
    if (nt->FileHeader.NumberOfSections > 256) return -1;
    if (nt->OptionalHeader.SizeOfImage < nt->OptionalHeader.SizeOfHeaders ||
        nt->OptionalHeader.SizeOfImage > 0x40000000) return -1;

    p->base = b;
    p->size = nt->OptionalHeader.SizeOfImage;
    p->headers_size = nt->OptionalHeader.SizeOfHeaders;
    p->nsec = nt->FileHeader.NumberOfSections;
    p->sec = IMAGE_FIRST_SECTION(nt);
    p->exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    p->exp_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    return 0;
}

static inline int bof_mempe_section_span(const BOF_MEM_PE *p, WORD i,
                                         DWORD *va, DWORD *span)
{
    DWORD v, s;

    if (!p || i >= p->nsec) return 0;
    v = p->sec[i].VirtualAddress;
    s = p->sec[i].Misc.VirtualSize;
    if (!s) s = p->sec[i].SizeOfRawData;
    if (s > p->size - v) s = p->size - v;
    if (!s) return 0;
    *va = v;
    *span = s;
    return 1;
}

/* Map an RVA inside the mapped image to a pointer, or NULL when unbacked. */
static inline void *bof_mempe_rva(const BOF_MEM_PE *p, DWORD rva)
{
    WORD i;
    DWORD va, span;

    if (!p || rva >= p->size) return NULL;
    if (rva < p->headers_size) return p->base + rva;
    for (i = 0; i < p->nsec; i++) {
        if (bof_mempe_section_span(p, i, &va, &span) &&
            rva >= va && rva - va < span)
            return p->base + rva;
    }
    return NULL;
}

static inline int bof_mempe_contains(const BOF_MEM_PE *p, const void *ptr,
                                     DWORD len)
{
    ULONG_PTR a, b;

    if (!p || !ptr) return 0;
    a = (ULONG_PTR)ptr;
    b = (ULONG_PTR)p->base;
    if (a < b) return 0;
    if (a - b >= p->size) return 0;
    if ((DWORD)(a - b) > p->size - len) return 0;
    return 1;
}

/* Bounds of the executable section containing addr. */
static inline int bof_mempe_exec_bounds(const BOF_MEM_PE *p, const void *addr,
                                        const unsigned char **lo,
                                        const unsigned char **hi)
{
    ULONG_PTR a, b;
    DWORD rva;
    WORD i;
    DWORD va, span;

    if (!p || !addr) return 0;
    a = (ULONG_PTR)addr;
    b = (ULONG_PTR)p->base;
    if (a < b || a - b >= p->size) return 0;
    rva = (DWORD)(a - b);
    for (i = 0; i < p->nsec; i++) {
        if (!(p->sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        if (!bof_mempe_section_span(p, i, &va, &span)) continue;
        if (rva >= va && rva - va < span) {
            if (lo) *lo = p->base + va;
            if (hi) *hi = p->base + va + span;
            return 1;
        }
    }
    return 0;
}

static inline int bof_mempe_export_rva(const BOF_MEM_PE *p, const char *name,
                                       DWORD *out_rva)
{
    IMAGE_EXPORT_DIRECTORY *ed;
    DWORD *names, *funcs;
    WORD *ords;
    DWORD i;

    if (!p || !name || !out_rva) return -1;
    if (!p->exp_rva || !p->exp_size) return -1;
    ed = (IMAGE_EXPORT_DIRECTORY *)bof_mempe_rva(p, p->exp_rva);
    if (!ed) return -1;
    if (ed->NumberOfNames > 65536 || ed->NumberOfFunctions > 65536) return -1;
    names = (DWORD *)bof_mempe_rva(p, ed->AddressOfNames);
    funcs = (DWORD *)bof_mempe_rva(p, ed->AddressOfFunctions);
    ords = (WORD *)bof_mempe_rva(p, ed->AddressOfNameOrdinals);
    if (!names || !funcs || !ords) return -1;

    for (i = 0; i < ed->NumberOfNames; i++) {
        char *s = (char *)bof_mempe_rva(p, names[i]);
        WORD ord;
        if (!s) continue;
        if (bof_strcmp(s, name) != 0) continue;
        ord = ords[i];
        if ((DWORD)ord >= ed->NumberOfFunctions) return -1;
        if (!funcs[ord]) return -1;
        *out_rva = funcs[ord];
        return 0;
    }
    return -1;
}

static inline void *bof_mempe_export(const BOF_MEM_PE *p, const char *name,
                                     DWORD *out_rva)
{
    DWORD rva = 0;
    void *addr;

    if (bof_mempe_export_rva(p, name, &rva) != 0) return NULL;
    addr = bof_mempe_rva(p, rva);
    if (!addr) return NULL;
    if (out_rva) *out_rva = rva;
    return addr;
}

/* Extract an SSN only when the stub starts with the clean 8-byte prologue. */
static inline int bof_mempe_stub_ssn(const unsigned char *s)
{
    DWORD ssn;

    if (!s) return -1;
    if (s[0] != 0x4c || s[1] != 0x8b || s[2] != 0xd1 || s[3] != 0xb8)
        return -1;
    ssn = (DWORD)s[4] | ((DWORD)s[5] << 8) |
          ((DWORD)s[6] << 16) | ((DWORD)s[7] << 24);
    if (ssn > 0x4000) return -1;
    return (int)ssn;
}

static inline int bof_mempe_resolve_ssn(const BOF_MEM_PE *p, const void *fn,
                                        BOF_SSN_INFO *info)
{
    const unsigned char *f = (const unsigned char *)fn;
    const unsigned char *lo = NULL, *hi = NULL;
    int direct, i;

    if (!info) return -1;
    bof_memzero(info, sizeof(*info));
    if (!p || !f) return -1;
    if (!bof_mempe_exec_bounds(p, f, &lo, &hi)) return -1;
    info->stub_rva = (DWORD)((ULONG_PTR)f - (ULONG_PTR)p->base);
    if (hi - f >= 8) {
        bof_memcpy(info->prologue, f, 8);
        info->have_prologue = 1;
    }

    direct = (hi - f >= 8) ? bof_mempe_stub_ssn(f) : -1;
    if (direct >= 0) {
        info->ssn = (DWORD)direct;
        info->method = 0;
        info->delta = 0;
        return 0;
    }

    /* Neighboring stubs sit 0x20 bytes apart.  Halo's Gate / Tartarus Gate. */
    for (i = 1; i < 500; i++) {
        const unsigned char *up = f + (SIZE_T)i * 0x20;
        const unsigned char *down = f - (SIZE_T)i * 0x20;
        int s;

        if (up + 8 <= hi) {
            s = bof_mempe_stub_ssn(up);
            if (s >= i) {
                info->ssn = (DWORD)(s - i);
                info->method = 1;
                info->delta = i;
                return 0;
            }
        }
        if (down >= lo) {
            s = bof_mempe_stub_ssn(down);
            if (s >= 0 && (DWORD)s + (DWORD)i <= 0x4000) {
                info->ssn = (DWORD)s + (DWORD)i;
                info->method = -1;
                info->delta = -i;
                return 0;
            }
        }
    }
    return -1;
}

/* Scan executable sections for a short byte pattern (e.g. FF 23 or 0F 05 C3). */
static inline void *bof_mempe_find_bytes(const BOF_MEM_PE *p,
                                         const unsigned char *pat,
                                         int patlen)
{
    WORD i;
    DWORD va, span, j;

    if (!p || !pat || patlen <= 0) return NULL;
    for (i = 0; i < p->nsec; i++) {
        const unsigned char *s;
        if (!(p->sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        if (!bof_mempe_section_span(p, i, &va, &span)) continue;
        s = p->base + va;
        if (span < (DWORD)patlen) continue;
        for (j = 0; j + (DWORD)patlen <= span; j++) {
            int k, ok = 1;
            for (k = 0; k < patlen; k++) {
                if (s[j + k] != pat[k]) { ok = 0; break; }
            }
            if (ok) return (void *)(s + j);
        }
    }
    return NULL;
}

static inline void *bof_mempe_find_syscall_gadget(const BOF_MEM_PE *p)
{
    static const unsigned char pat[3] = { 0x0f, 0x05, 0xc3 };
    return bof_mempe_find_bytes(p, pat, 3);
}

static inline void *bof_mempe_find_jmp_rbx(const BOF_MEM_PE *p)
{
    static const unsigned char pat[2] = { 0xff, 0x23 };
    return bof_mempe_find_bytes(p, pat, 2);
}

/*
 * Build a 21-byte indirect syscall thunk:
 *   49 bb <gadget64>     mov r11, gadget
 *   4c 8b d1             mov r10, rcx
 *   b8 <ssn32>           mov eax, ssn
 *   41 ff e3             jmp r11
 *
 * The thunk preserves the normal Windows x64 ABI stack layout, so a direct
 * call with the Nt* signature works.  R11 and RCX are volatile per the ABI
 * and are also clobbered by the syscall instruction itself.
 */
static inline void bof_indirect_thunk(unsigned char out[21], DWORD ssn,
                                      void *gadget)
{
    ULONG_PTR g = (ULONG_PTR)gadget;
    out[0] = 0x49; out[1] = 0xbb;
    bof_memcpy(out + 2, &g, sizeof(g));
    out[10] = 0x4c; out[11] = 0x8b; out[12] = 0xd1;
    out[13] = 0xb8;
    out[14] = (unsigned char)(ssn & 0xff);
    out[15] = (unsigned char)((ssn >> 8) & 0xff);
    out[16] = (unsigned char)((ssn >> 16) & 0xff);
    out[17] = (unsigned char)((ssn >> 24) & 0xff);
    out[18] = 0x41; out[19] = 0xff; out[20] = 0xe3;
}

#endif /* ADAPTIX_SYSCALLHELP_H */
