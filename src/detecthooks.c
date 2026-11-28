/*
 * bof-detecthooks [module]
 *
 * Compare the in-memory image of a module (ntdll by default) with the clean
 * copy on disk, export by export.  Any export whose first bytes differ is
 * reported with the on-disk and live bytes; relative jumps are resolved and
 * flagged when they leave the module, which is the usual shape of an EDR
 * inline hook.
 *
 * This is read-only.  Use bof-patchntdll or bof-unhook to repair ntdll.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "pehelp.h"

#define CMP_LEN 24

static void hexdump(const unsigned char *p, int n, char *out, int cap)
{
    int i, off = 0;
    for (i = 0; i < n && off < cap - 4; i++) {
        char h[3];
        bof_hex(p[i], 2, h);
        if (i) out[off++] = ' ';
        out[off++] = h[0];
        out[off++] = h[1];
    }
    out[off] = 0;
}

/* Walk the export name table in a PE file. */
static int next_export(const bof_pe *pe, DWORD *index, char *name, int namesz,
                       DWORD *rva)
{
    DWORD exp_rva = *(const DWORD *)(pe->file + pe->opt + 112);
    DWORD exp_off, nnames, names_rva, ords_rva, funcs_rva;
    DWORD names_off, ords_off, funcs_off;
    DWORD i = *index;

    if (!exp_rva) return 0;
    if (bof_pe_off(pe, exp_rva, &exp_off) != 0) return 0;
    if (exp_off + 40 > pe->size) return 0;

    nnames   = *(const DWORD *)(pe->file + exp_off + 24);
    funcs_rva = *(const DWORD *)(pe->file + exp_off + 28);
    names_rva = *(const DWORD *)(pe->file + exp_off + 32);
    ords_rva  = *(const DWORD *)(pe->file + exp_off + 36);
    if (bof_pe_off(pe, names_rva, &names_off) != 0 ||
        bof_pe_off(pe, ords_rva, &ords_off) != 0 ||
        bof_pe_off(pe, funcs_rva, &funcs_off) != 0)
        return 0;

    for (; i < nnames && i < 8192; i++) {
        DWORD nrva, noff, ord, frva;
        int n = 0;
        if (names_off + (i + 1) * 4 > pe->size ||
            ords_off + (i + 1) * 2 > pe->size)
            return 0;
        nrva = *(const DWORD *)(pe->file + names_off + i * 4);
        if (bof_pe_off(pe, nrva, &noff) != 0) continue;
        while (noff < pe->size && pe->file[noff] && n < namesz - 1)
            name[n++] = (char)pe->file[noff++];
        name[n] = 0;
        ord = *(const WORD *)(pe->file + ords_off + i * 2);
        if (funcs_off + (ord + 1) * 4 > pe->size) continue;
        frva = *(const DWORD *)(pe->file + funcs_off + ord * 4);
        if (!frva) continue;
        *rva = frva;
        *index = i + 1;
        return 1;
    }
    return 0;
}

static unsigned long long resolve_redirect(unsigned long long addr,
                                           const unsigned char *p,
                                           unsigned long long base,
                                           unsigned long long size,
                                           int *outside)
{
    unsigned long long target = 0;
    *outside = 0;

    if (p[0] == 0xE9) {
        int rel = *(const int *)(p + 1);
        target = addr + 5 + (long long)rel;
    } else if (p[0] == 0xEB) {
        signed char rel = (signed char)p[1];
        target = addr + 2 + (long long)rel;
    } else if (p[0] == 0xFF && p[1] == 0x25) {
        int rel = *(const int *)(p + 2);
        unsigned long long slot = addr + 6 + (long long)rel;
        if (bof_mem_readable((const void *)(ULONG_PTR)slot))
            target = *(const unsigned long long *)(ULONG_PTR)slot;
    } else if (p[0] == 0x48 && p[1] == 0xFF && p[2] == 0x25) {
        int rel = *(const int *)(p + 3);
        unsigned long long slot = addr + 7 + (long long)rel;
        if (bof_mem_readable((const void *)(ULONG_PTR)slot))
            target = *(const unsigned long long *)(ULONG_PTR)slot;
    } else if (p[0] == 0x48 && p[1] == 0xB8 && p[11] == 0xFF && p[12] == 0xE0) {
        target = *(const unsigned long long *)(p + 2);
    } else {
        return 0;
    }

    if (target && (target < base || target >= base + size))
        *outside = 1;
    return target;
}

void go(char *args, int alen)
{
    datap parser;
    char *modname = "";
    int mlen = 0;
    char path[MAX_PATH];
    unsigned char *file = NULL;
    unsigned int fsize = 0;
    bof_pe pe;
    HMODULE mod;
    unsigned char *base;
    unsigned long long size, addr;
    DWORD index = 0, rva;
    char name[256];
    int total = 0, changed = 0, outside_hooks = 0, failed = 0;

    BeaconDataParse(&parser, args, alen);
    modname = BeaconDataExtract(&parser, &mlen);
    if (!modname || !modname[0]) modname = "ntdll.dll";

    if (!KERNEL32$GetSystemDirectoryA(path, sizeof(path))) {
        bof_error_win32("GetSystemDirectory", KERNEL32$GetLastError(),
                        "cannot locate the system directory");
        return;
    }
    bof_strncat(path, "\\", sizeof(path) - bof_strlen(path) - 1);
    bof_strncat(path, modname, sizeof(path) - bof_strlen(path) - 1);

    if (bof_read_file(path, &file, &fsize) != 0) {
        bof_error_win32("read module", KERNEL32$GetLastError(),
                        "the clean image is not readable");
        bof_error_context("path", path);
        return;
    }
    if (bof_pe_init(&pe, file, fsize) != 0) {
        bof_error_text("parse module", "not a valid PE32+ image");
        KERNEL32$VirtualFree(file, 0, MEM_RELEASE);
        return;
    }

    mod = KERNEL32$GetModuleHandleA(modname);
    if (!mod) {
        bof_error_win32("GetModuleHandle", KERNEL32$GetLastError(),
                        "the module is not loaded in this process");
        bof_error_context("module", modname);
        KERNEL32$VirtualFree(file, 0, MEM_RELEASE);
        return;
    }
    base = (unsigned char *)mod;
    size = *(const DWORD *)(pe.file + pe.opt + 56); /* SizeOfImage */

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ inline hook scan: %s ================\n",
                 modname);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] disk: %s\n", path);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] live: %p size 0x%llx\n",
                 base, size);

    while (next_export(&pe, &index, name, sizeof(name), &rva)) {
        unsigned char disk[CMP_LEN];
        unsigned char live[CMP_LEN];
        int i, diff = 0;

        if (bof_pe_export_bytes(&pe, name, disk, CMP_LEN) != 0)
            continue;
        addr = (unsigned long long)(ULONG_PTR)(base + rva);
        if (!bof_mem_readable((const void *)(ULONG_PTR)addr)) {
            failed++;
            continue;
        }
        bof_memcpy(live, (const void *)(ULONG_PTR)addr, CMP_LEN);
        total++;

        for (i = 0; i < CMP_LEN; i++) {
            if (disk[i] != live[i]) { diff = 1; break; }
        }
        if (!diff) continue;

        changed++;
        {
            char d[3 * CMP_LEN], l[3 * CMP_LEN];
            int outside = 0;
            unsigned long long target;

            hexdump(disk, CMP_LEN, d, sizeof(d));
            hexdump(live, CMP_LEN, l, sizeof(l));
            target = resolve_redirect(addr, live, (unsigned long long)(ULONG_PTR)base,
                                      size, &outside);
            BeaconPrintf(CALLBACK_OUTPUT, "[!] %s  at 0x%llx\n", name, addr);
            BeaconPrintf(CALLBACK_OUTPUT, "    disk: %s\n", d);
            BeaconPrintf(CALLBACK_OUTPUT, "    live: %s\n", l);
            if (target) {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "    jump: 0x%llx %s\n", target,
                             outside ? "OUTSIDE module (suspicious)" :
                                       "inside module");
                if (outside) outside_hooks++;
            } else {
                BeaconPrintf(CALLBACK_OUTPUT, "    jump: <non-branch prologue change>\n");
            }
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d export(s) compared, %d changed, %d outside-module, %d unreadable\n",
                 total, changed, outside_hooks, failed);
    if (!changed)
        BeaconPrintf(CALLBACK_OUTPUT, "[+] no export prologue differs from disk\n");

    KERNEL32$VirtualFree(file, 0, MEM_RELEASE);
}
