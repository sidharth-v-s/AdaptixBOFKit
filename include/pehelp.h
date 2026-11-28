/*
 * AdaptixBOFKit - tiny PE parser used by the ntdll BOFs.
 *
 * Reads only what is needed to resolve an export RVA in a file on disk and to
 * map that RVA to a file offset.  The file is treated as read-only data.
 */
#ifndef ADAPTIX_PEHELP_H
#define ADAPTIX_PEHELP_H

#include <windows.h>
#include "bofdefs.h"
#include "helpers.h"

typedef struct {
    const unsigned char *file;
    DWORD size;
    DWORD nt;          /* offset of the PE signature */
    DWORD opt;         /* offset of the optional header */
    DWORD sections;    /* offset of the section table */
    WORD  nsec;
} bof_pe;

static inline int bof_pe_init(bof_pe *pe, const unsigned char *file, DWORD size)
{
    DWORD lfanew;

    if (!file || size < 0x100) return -1;
    if (file[0] != 'M' || file[1] != 'Z') return -1;
    lfanew = *(const DWORD *)(file + 0x3c);
    if (lfanew + 0x100 > size) return -1;
    if (file[lfanew] != 'P' || file[lfanew + 1] != 'E' ||
        file[lfanew + 2] != 0 || file[lfanew + 3] != 0) return -1;
    pe->file = file;
    pe->size = size;
    pe->nt = lfanew;
    pe->nsec = *(const WORD *)(file + lfanew + 6);
    pe->opt = lfanew + 24;
    pe->sections = pe->opt + *(const WORD *)(file + lfanew + 20);
    if (pe->sections + (DWORD)pe->nsec * 40 > size) return -1;
    return 0;
}

/* Map an RVA to a file offset. */
static inline int bof_pe_off(const bof_pe *pe, DWORD rva, DWORD *off)
{
    WORD i;

    if (rva < 0x1000) { *off = rva; return 0; }
    for (i = 0; i < pe->nsec; i++) {
        const unsigned char *s = pe->file + pe->sections + (DWORD)i * 40;
        DWORD va = *(const DWORD *)(s + 12);
        DWORD vsz = *(const DWORD *)(s + 8);
        DWORD rawsz = *(const DWORD *)(s + 16);
        DWORD raw = *(const DWORD *)(s + 20);
        DWORD span = (vsz > rawsz) ? vsz : rawsz;
        if (rva >= va && rva < va + span) {
            if (rva - va >= rawsz) return -1;
            *off = raw + (rva - va);
            if (*off >= pe->size) return -1;
            return 0;
        }
    }
    return -1;
}

/* Resolve an export name to an RVA. */
static inline int bof_pe_export_rva(const bof_pe *pe, const char *name,
                                    DWORD *rva)
{
    DWORD exp_rva, exp_off;
    DWORD nnames, funcs, names, ords;
    DWORD i;

    exp_rva = *(const DWORD *)(pe->file + pe->opt + 112);
    if (!exp_rva) return -1;
    if (bof_pe_off(pe, exp_rva, &exp_off) != 0) return -1;
    if (exp_off + 40 > pe->size) return -1;

    nnames = *(const DWORD *)(pe->file + exp_off + 24);
    funcs  = *(const DWORD *)(pe->file + exp_off + 28);
    names  = *(const DWORD *)(pe->file + exp_off + 32);
    ords   = *(const DWORD *)(pe->file + exp_off + 36);
    if (nnames > 65536) return -1;

    {
        DWORD noff, foff, ooff;
        if (bof_pe_off(pe, names, &noff) != 0) return -1;
        if (bof_pe_off(pe, funcs, &foff) != 0) return -1;
        if (bof_pe_off(pe, ords, &ooff) != 0) return -1;

        for (i = 0; i < nnames; i++) {
            DWORD nrva = *(const DWORD *)(pe->file + noff + i * 4);
            DWORD soff;
            const char *s;
            WORD ord;
            DWORD frva;

            if (bof_pe_off(pe, nrva, &soff) != 0) continue;
            if (soff >= pe->size) continue;
            s = (const char *)(pe->file + soff);
            if (bof_strcmp(s, name) != 0) continue;

            ord = *(const WORD *)(pe->file + ooff + i * 2);
            if ((DWORD)ord * 4 + foff + 4 > pe->size) return -1;
            frva = *(const DWORD *)(pe->file + foff + (DWORD)ord * 4);
            if (!frva) return -1;
            *rva = frva;
            return 0;
        }
    }
    return -1;
}

/* Copy bytes of an export straight out of the file image. */
static inline int bof_pe_export_bytes(const bof_pe *pe, const char *name,
                                      unsigned char *out, int want)
{
    DWORD rva, off;
    int i;

    if (bof_pe_export_rva(pe, name, &rva) != 0) return -1;
    if (bof_pe_off(pe, rva, &off) != 0) return -1;
    if (off + (DWORD)want > pe->size) return -1;
    for (i = 0; i < want; i++) out[i] = pe->file[off + i];
    return 0;
}

/* Length of a complete syscall stub in a clean image (up to the first ret).
 * Falls back to 16 bytes when the prologue is not recognised. */
static inline int bof_pe_stub_len(const unsigned char *stub, int len)
{
    int i;
    if (!stub) return 16;
    for (i = 0; i + 2 < len; i++) {
        if (stub[i] == 0x0f && stub[i + 1] == 0x05 && stub[i + 2] == 0xc3)
            return i + 3;
        if (stub[i] == 0xcd && stub[i + 1] == 0x2e && stub[i + 2] == 0xc3)
            return i + 3;
    }
    return 16;
}

/* Syscall number from a clean x64 ntdll stub:
 *   4c 8b d1          mov r10, rcx
 *   b8 xx xx 00 00    mov eax, ssn
 * Any other prologue returns -1.
 */
static inline int bof_pe_stub_ssn(const unsigned char *stub, int len)
{
    int i;
    if (!stub || len < 8) return -1;
    for (i = 0; i + 8 <= len && i < 16; i++) {
        if (stub[i] == 0x4c && stub[i + 1] == 0x8b && stub[i + 2] == 0xd1 &&
            stub[i + 3] == 0xb8)
            return (int)(stub[i + 4] | (stub[i + 5] << 8) |
                         (stub[i + 6] << 16) | (stub[i + 7] << 24));
    }
    return -1;
}

#endif /* ADAPTIX_PEHELP_H */
