/*
 * bof-pebwalk <pid> [mode] [reveal]     (pid 0 = current process)
 *
 * Read a target process PEB directly (NtQueryInformationProcess +
 * ReadProcessMemory) and print:
 *
 *   image       full image path
 *   cmd         command line
 *   env         environment variable names (values only with reveal=1)
 *   modules     loader module list with base and size
 *   flags       BeingDebugged, NtGlobalFlag, OS build, heap flags
 *   all         everything above (default)
 *
 * This does not use WMI, PowerShell or CreateToolhelp32Snapshot for process
 * data.  Environment values are redacted by default so secrets do not end up
 * in the operator log.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "prochunt.h"

static void emit_module(const char *name, unsigned long long base,
                        unsigned int size, void *ctx)
{
    (void)ctx;
    BeaconPrintf(CALLBACK_OUTPUT, "  0x%016llx  0x%08x  %s\n",
                 base, size, name[0] ? name : "?");
}

void go(char *args, int alen)
{
    datap parser;
    int pid = 0;
    char *mode = NULL;
    int mlen = 0, reveal = 0;
    HANDLE hp;
    unsigned long long peb = 0, params = 0;
    char text[2048];
    int do_image, do_cmd, do_env, do_mods, do_flags;

    BeaconDataParse(&parser, args, alen);
    pid = BeaconDataInt(&parser);
    mode = BeaconDataExtract(&parser, &mlen);
    reveal = BeaconDataInt(&parser);
    if (!mode || !mode[0]) mode = "all";

    do_image = bof_stricmp(mode, "all") == 0 || bof_stricmp(mode, "image") == 0;
    do_cmd   = bof_stricmp(mode, "all") == 0 || bof_stricmp(mode, "cmd") == 0 ||
               bof_stricmp(mode, "cmdline") == 0;
    do_env   = bof_stricmp(mode, "all") == 0 || bof_stricmp(mode, "env") == 0;
    do_mods  = bof_stricmp(mode, "all") == 0 || bof_stricmp(mode, "modules") == 0 ||
               bof_stricmp(mode, "mods") == 0;
    do_flags = bof_stricmp(mode, "all") == 0 || bof_stricmp(mode, "flags") == 0;
    if (!do_image && !do_cmd && !do_env && !do_mods && !do_flags) {
        BeaconPrintf(CALLBACK_ERROR,
                     "usage: pebwalk <pid> [image|cmd|env|modules|flags|all] [reveal]\n");
        return;
    }
    if (pid <= 0) {
        /* 0 means "the process this BOF is running in". */
        pid = (int)KERNEL32$GetCurrentProcessId();
    }

    hp = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                              FALSE, (DWORD)pid);
    if (!hp) {
        bof_error_win32("OpenProcess", KERNEL32$GetLastError(),
                        "PEB reads need PROCESS_VM_READ; try an elevated context");
        bof_error_num("pid", (unsigned long long)pid);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ PEB walk ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] PID %d\n", pid);

    if (bof_proc_peb(hp, &peb, &params) != 0 || !params) {
        bof_error_win32("NtQueryInformationProcess/ReadProcessMemory",
                        KERNEL32$GetLastError(),
                        "the PEB is not readable; the process may be protected or exiting");
        KERNEL32$CloseHandle(hp);
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] PEB=0x%llx ProcessParameters=0x%llx\n",
                 peb, params);

    if (do_flags) {
        unsigned char being = 0;
        DWORD ntglobal = 0, osmajor = 0, osminor = 0, osbuild = 0;
        DWORD heapflags = 0, forceflags = 0;
        unsigned long long heap = 0;

        bof_read_proc(hp, peb + 0x02, &being, sizeof(being));
        bof_read_proc(hp, peb + 0xBC, &ntglobal, sizeof(ntglobal));
        bof_read_proc(hp, peb + 0x118, &osmajor, sizeof(osmajor));
        bof_read_proc(hp, peb + 0x11A, &osminor, sizeof(osminor));
        bof_read_proc(hp, peb + 0x11C, &osbuild, sizeof(osbuild));
        bof_read_proc(hp, peb + 0x30, &heap, sizeof(heap));
        if (heap) {
            bof_read_proc(hp, heap + 0x70, &heapflags, sizeof(heapflags));
            bof_read_proc(hp, heap + 0x74, &forceflags, sizeof(forceflags));
        }
        BeaconPrintf(CALLBACK_OUTPUT, "[flags]\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  BeingDebugged : %u\n", (unsigned)being);
        BeaconPrintf(CALLBACK_OUTPUT, "  NtGlobalFlag  : 0x%08lx%s\n",
                     (unsigned long)ntglobal,
                     (ntglobal & 0x70) ? "  [!] 0x70 set (debug/heap checks)" : "");
        BeaconPrintf(CALLBACK_OUTPUT, "  OS version    : %lu.%lu build %lu\n",
                     (unsigned long)osmajor, (unsigned long)osminor,
                     (unsigned long)osbuild);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  ProcessHeap   : 0x%016llx flags=0x%08lx force=0x%08lx\n",
                     heap, (unsigned long)heapflags, (unsigned long)forceflags);
        if ((heapflags & 0x50000062) || forceflags)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  [!] heap flags look like debug/validation settings\n");
    }

    if (do_image) {
        if (bof_proc_image(hp, params, text, sizeof(text)) == 0)
            BeaconPrintf(CALLBACK_OUTPUT, "[image]\n  %s\n", text);
        else
            BeaconPrintf(CALLBACK_OUTPUT, "[image]\n  <unreadable>\n");
    }
    if (do_cmd) {
        if (bof_proc_cmdline(hp, params, text, sizeof(text)) == 0)
            BeaconPrintf(CALLBACK_OUTPUT, "[cmdline]\n  %s\n", text);
        else
            BeaconPrintf(CALLBACK_OUTPUT, "[cmdline]\n  <unreadable>\n");
    }
    if (do_env) {
        wchar_t *env = NULL;
        int bytes = bof_proc_envw(hp, params, &env);
        if (bytes > 0 && env) {
            wchar_t *p = env;
            int guard = 0, count = 0;
            BeaconPrintf(CALLBACK_OUTPUT, "[environment]%s\n",
                         reveal ? "" : " (values redacted)");
            while (*p && guard++ < 4096) {
                int wlen = bof_wcslen(p);
                char line[2048];
                bof_w2a(p, line, sizeof(line));
                if (line[0]) {
                    char *eq = bof_strchr(line, '=');
                    if (eq) {
                        if (reveal) {
                            BeaconPrintf(CALLBACK_OUTPUT, "  %s\n", line);
                        } else {
                            *eq = 0;
                            BeaconPrintf(CALLBACK_OUTPUT,
                                         "  %s=<redacted>\n", line);
                        }
                    } else {
                        BeaconPrintf(CALLBACK_OUTPUT, "  %s\n", line);
                    }
                    count++;
                }
                p += wlen + 1;
            }
            BeaconPrintf(CALLBACK_OUTPUT, "  (%d variable(s))\n", count);
            KERNEL32$VirtualFree(env, 0, MEM_RELEASE);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "[environment]\n  <unreadable>\n");
        }
    }
    if (do_mods) {
        int n;
        BeaconPrintf(CALLBACK_OUTPUT, "[modules]\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  %-18s %-10s %s\n", "BASE", "SIZE", "NAME");
        n = bof_proc_modules(hp, peb, emit_module, NULL);
        if (n < 0)
            BeaconPrintf(CALLBACK_OUTPUT, "  <loader list unreadable>\n");
        else
            BeaconPrintf(CALLBACK_OUTPUT, "  (%d module(s))\n", n);
    }

    KERNEL32$CloseHandle(hp);
}
