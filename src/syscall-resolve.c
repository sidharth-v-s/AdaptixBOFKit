/*
 * bof-syscall-resolve [functions]
 *
 * Resolve syscall numbers from the *in-memory* ntdll image using Halo's
 * Gate / Tartarus Gate style neighbor scanning.  Unlike bof-syscallstub,
 * which reads the clean ntdll.dll file from disk, this BOF intentionally
 * works from the loaded image so it reflects the stubs/hooks in this
 * process.  It resolves export RVAs from the in-memory export directory,
 * decodes the direct `4c 8b d1 b8 <ssn>` prologue, and if that is hooked
 * scans neighboring stubs at 0x20-byte steps, adjusting the SSN by the signed
 * distance to the neighbor.
 *
 * No memory is modified.  The output also reports the `syscall; ret` gadget
 * used by bof-indirect-syscall-exec and bof-stack-spoof.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "syscallhelp.h"

static const char *default_funcs =
    "NtOpenProcess,NtAllocateVirtualMemory,NtWriteVirtualMemory,"
    "NtProtectVirtualMemory,NtFreeVirtualMemory,NtCreateThreadEx,"
    "NtCreateFile,NtReadVirtualMemory,NtQuerySystemInformation,"
    "NtQueryInformationProcess,NtSetInformationThread,NtCreateUserProcess,"
    "NtDelayExecution,NtWaitForSingleObject,NtClose";

static int next_name(const char **pp, char *out, int cap)
{
    const char *p = *pp;
    int n = 0;

    while (*p == ' ' || *p == ',' || *p == '\t') p++;
    if (!*p) return 0;
    while (*p && *p != ',' && *p != ' ' && *p != '\t' && n < cap - 1)
        out[n++] = *p++;
    out[n] = 0;
    *pp = p;
    return n > 0;
}

void go(char *args, int alen)
{
    datap parser;
    char *list = NULL;
    int llen = 0;
    HMODULE ntdll;
    BOF_MEM_PE pe;
    void *gadget;
    const char *p;
    char name[128];
    int found = 0, direct = 0, neighbor = 0, unresolved = 0;

    if (args && alen > 0) {
        BeaconDataParse(&parser, args, alen);
        list = BeaconDataExtract(&parser, &llen);
    }
    if (!list || !list[0]) list = (char *)default_funcs;

    ntdll = KERNEL32$GetModuleHandleA("ntdll.dll");
    if (!ntdll) {
        bof_error_win32("GetModuleHandle(ntdll.dll)", KERNEL32$GetLastError(),
                        "ntdll is not loaded in this process");
        return;
    }
    if (bof_mempe_init(&pe, ntdll) != 0) {
        bof_error_text("parse in-memory ntdll", "not a valid PE32+ image");
        return;
    }
    gadget = bof_mempe_find_syscall_gadget(&pe);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ Runtime syscall resolver ================\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] ntdll @ %p size 0x%lx, exports RVA 0x%lx size 0x%lx\n",
                 ntdll, (unsigned long)pe.size,
                 (unsigned long)pe.exp_rva, (unsigned long)pe.exp_size);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] syscall;ret gadget: %s%p\n",
                 gadget ? "" : "<not found> ", gadget);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-32s %-7s %-14s %s\n",
                 "FUNCTION", "SSN", "SOURCE", "STUB");

    p = list;
    while (next_name(&p, name, sizeof(name))) {
        DWORD rva = 0;
        void *fn = bof_mempe_export(&pe, name, &rva);
        BOF_SSN_INFO info;

        if (!fn) {
            BeaconPrintf(CALLBACK_OUTPUT, "  %-32s %-7s %-14s <not exported>\n",
                         name, "-", "-");
            unresolved++;
            continue;
        }
        if (bof_mempe_resolve_ssn(&pe, fn, &info) != 0) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-32s %-7s %-14s %p\n",
                         name, "-", "no-stub", fn);
            unresolved++;
            continue;
        }

        found++;
        if (info.method == 0) {
            direct++;
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-32s 0x%03lx  %-14s %p\n",
                         name, (unsigned long)info.ssn, "direct", fn);
        } else {
            neighbor++;
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-32s 0x%03lx  %-14s %p (delta %+d)\n",
                         name, (unsigned long)info.ssn,
                         info.method > 0 ? "neighbor-up" : "neighbor-down",
                         fn, info.delta);
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d resolved (%d direct, %d via neighbor), %d unresolved\n",
                 found, direct, neighbor, unresolved);
    if (!gadget)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[!] no syscall;ret gadget found; indirect callers will fail\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] this is an in-memory resolver; compare bof-syscallstub "
                 "(on-disk clean image)\n");
}
