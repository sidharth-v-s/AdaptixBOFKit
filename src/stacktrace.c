/*
 * bof-stacktrace <pid> <tid> [max-frames]
 *
 * Suspend one thread, grab its CONTEXT and walk the remote x64 stack with
 * StackWalk64.  Frames are resolved through dbghelp when symbols are
 * available; otherwise the owning module and offset are printed.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static BOOL CALLBACK read_proc64(HANDLE hp, DWORD64 base, PVOID buf,
                                 DWORD size, LPDWORD got)
{
    SIZE_T n = 0;
    if (KERNEL32$ReadProcessMemory(hp, (LPCVOID)(ULONG_PTR)base, buf, size, &n)) {
        if (got) *got = (DWORD)n;
        return TRUE;
    }
    if (got) *got = 0;
    return FALSE;
}

void go(char *args, int alen)
{
    datap parser;
    int pid, tid, max = 20;
    HANDLE hp = NULL, ht = NULL;
    CONTEXT ctx;
    STACKFRAME64 frame;
    int i, frames = 0;
    DWORD symopts;

    BeaconDataParse(&parser, args, alen);
    pid = BeaconDataInt(&parser);
    tid = BeaconDataInt(&parser);
    max = BeaconDataInt(&parser);
    if (max <= 0 || max > 128) max = 20;
    if (pid <= 0 || tid <= 0) {
        BeaconPrintf(CALLBACK_ERROR,
                     "usage: stacktrace <pid> <tid> [max-frames]\n");
        return;
    }

    hp = KERNEL32$OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                              FALSE, (DWORD)pid);
    if (!hp) {
        bof_error_win32("OpenProcess", KERNEL32$GetLastError(),
                        "remote stack walking needs PROCESS_VM_READ");
        bof_error_num("pid", (unsigned long long)pid);
        return;
    }
    ht = KERNEL32$OpenThread(0x0008 /* THREAD_GET_CONTEXT */ |
                             0x0002 /* THREAD_SUSPEND_RESUME */ |
                             0x0040 /* THREAD_QUERY_INFORMATION */,
                             FALSE, (DWORD)tid);
    if (!ht) {
        bof_error_win32("OpenThread", KERNEL32$GetLastError(),
                        "cannot open the target thread");
        bof_error_num("tid", (unsigned long long)tid);
        KERNEL32$CloseHandle(hp);
        return;
    }

    if (KERNEL32$SuspendThread(ht) == (DWORD)-1) {
        bof_error_win32("SuspendThread", KERNEL32$GetLastError(),
                        "cannot suspend the target thread");
        KERNEL32$CloseHandle(ht);
        KERNEL32$CloseHandle(hp);
        return;
    }

    bof_memzero(&ctx, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_FULL;
    if (!KERNEL32$GetThreadContext(ht, &ctx)) {
        bof_error_win32("GetThreadContext", KERNEL32$GetLastError(),
                        "cannot read the target thread context");
        KERNEL32$ResumeThread(ht);
        KERNEL32$CloseHandle(ht);
        KERNEL32$CloseHandle(hp);
        return;
    }

    symopts = DBGHELP$SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS |
                                    SYMOPT_NO_PROMPTS);
    (void)symopts;
    if (!DBGHELP$SymInitialize(hp, NULL, FALSE)) {
        bof_error_win32("SymInitialize", KERNEL32$GetLastError(),
                        "symbol resolution disabled; raw module+offset is still shown");
    }

    bof_memzero(&frame, sizeof(frame));
    frame.AddrPC.Offset = ctx.Rip;
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrStack.Offset = ctx.Rsp;
    frame.AddrStack.Mode = AddrModeFlat;
    frame.AddrFrame.Offset = ctx.Rbp;
    frame.AddrFrame.Mode = AddrModeFlat;

    BeaconPrintf(CALLBACK_OUTPUT, "================ stack: PID %d TID %d ================\n",
                 pid, tid);
    BeaconPrintf(CALLBACK_OUTPUT, "  #  address             frame\n");

    for (i = 0; i < max; i++) {
        char line[1024];
        DWORD64 disp = 0;
        char symbuf[sizeof(SYMBOL_INFO) + 512];
        SYMBOL_INFO *sym = (SYMBOL_INFO *)symbuf;
        IMAGEHLP_MODULE64 mi;

        if (!DBGHELP$StackWalk64(IMAGE_FILE_MACHINE_AMD64, hp, ht, &frame,
                                 &ctx, read_proc64,
                                 DBGHELP$SymFunctionTableAccess64,
                                 DBGHELP$SymGetModuleBase64, NULL)) {
            if (i == 0) {
                bof_error_win32("StackWalk64", KERNEL32$GetLastError(),
                                "the stack could not be unwound (x64 frame pointers may be omitted)");
            }
            break;
        }
        if (!frame.AddrPC.Offset) break;

        line[0] = 0;
        bof_memzero(symbuf, sizeof(symbuf));
        sym->SizeOfStruct = sizeof(SYMBOL_INFO);
        sym->MaxNameLen = 512;
        if (DBGHELP$SymFromAddr(hp, frame.AddrPC.Offset, &disp, sym) && sym->Name[0]) {
            bof_snprintf(line, sizeof(line), "%s+0x%llx",
                         sym->Name, (unsigned long long)disp);
        } else {
            bof_memzero(&mi, sizeof(mi));
            mi.SizeOfStruct = sizeof(mi);
            if (DBGHELP$SymGetModuleInfo64(hp, frame.AddrPC.Offset, &mi) &&
                mi.ModuleName[0]) {
                bof_snprintf(line, sizeof(line), "%s+0x%llx", mi.ModuleName,
                             (unsigned long long)(frame.AddrPC.Offset -
                                                  mi.BaseOfImage));
            } else {
                bof_snprintf(line, sizeof(line), "0x%llx",
                             (unsigned long long)frame.AddrPC.Offset);
            }
        }
        BeaconPrintf(CALLBACK_OUTPUT, "  %-2d 0x%016llx  %s\n", i,
                     (unsigned long long)frame.AddrPC.Offset, line);
        frames++;
    }

    DBGHELP$SymCleanup(hp);
    KERNEL32$ResumeThread(ht);
    KERNEL32$CloseHandle(ht);
    KERNEL32$CloseHandle(hp);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d frame(s)\n", frames);
}
