/*
 * bof-threadlist <pid>                  (pid 0 = current process)
 *
 * Detailed thread enumeration for one process:
 *   TID, start address, state, wait reason, CPU time, priority, TEB.
 * Start addresses outside every loaded image are marked unbacked, which is a
 * useful hint for injected/remote threads.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "prochunt.h"
#include "syshelp.h"

typedef struct {
    NTSTATUS ExitStatus;
    PVOID TebBaseAddress;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} BOF_TBI;

typedef struct {
    ULONG_PTR base;
    unsigned int size;
} img_range;

typedef struct {
    img_range r[512];
    int n;
} img_ctx;

static void collect_module(const char *name, unsigned long long base,
                           unsigned int size, void *vctx)
{
    img_ctx *c = (img_ctx *)vctx;
    (void)name;
    if (c->n < (int)(sizeof(c->r) / sizeof(c->r[0]))) {
        c->r[c->n].base = (ULONG_PTR)base;
        c->r[c->n].size = size;
        c->n++;
    }
}

static int in_image(img_ctx *c, ULONG_PTR addr)
{
    int i;
    if (!addr) return 1;
    for (i = 0; i < c->n; i++) {
        if (addr >= c->r[i].base && addr < c->r[i].base + c->r[i].size)
            return 1;
    }
    return 0;
}

void go(char *args, int alen)
{
    datap parser;
    int pid, max = 2048;
    void *buf = NULL;
    ULONG buflen = 0;
    NTSTATUS st;
    BOF_SPI_FULL *spi;
    BOF_SPI_FULL *found = NULL;
    img_ctx imgs;
    HANDLE hp = NULL;
    unsigned long long peb = 0;
    int i, shown = 0;

    BeaconDataParse(&parser, args, alen);
    pid = BeaconDataInt(&parser);
    max = BeaconDataInt(&parser);
    if (max <= 0 || max > 8192) max = 2048;
    if (pid <= 0) {
        /* 0 means "the process this BOF is running in". */
        pid = (int)KERNEL32$GetCurrentProcessId();
    }

    st = bof_nt_si(5 /* SystemProcessInformation */, &buf, &buflen);
    if (st < 0 || !buf) {
        bof_error_ntstatus("NtQuerySystemInformation(SystemProcessInformation)",
                           st, "cannot enumerate processes");
        return;
    }

    spi = (BOF_SPI_FULL *)buf;
    for (;;) {
        if ((DWORD)(ULONG_PTR)spi->UniqueProcessId == (DWORD)pid) {
            found = spi;
            break;
        }
        if (!spi->NextEntryOffset) break;
        spi = (BOF_SPI_FULL *)((BYTE *)spi + spi->NextEntryOffset);
    }
    if (!found) {
        bof_error_text("threadlist", "PID not found in the process snapshot");
        bof_error_num("pid", (unsigned long long)pid);
        KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
        return;
    }

    bof_memzero(&imgs, sizeof(imgs));
    hp = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                              FALSE, (DWORD)pid);
    if (hp) {
        unsigned long long params = 0;
        if (bof_proc_peb(hp, &peb, &params) == 0)
            bof_proc_modules(hp, peb, collect_module, &imgs);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ threads: PID %d ================\n",
                 pid);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-8s %-18s %-13s %-18s %-10s %-6s %-16s\n",
                 "TID", "Start", "State", "Wait reason", "CPU(ms)", "Pri", "TEB");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  -------- ------------------ ------------- "
                 "------------------ ---------- ------ ----------------\n");

    {
        BOF_STI *th = (BOF_STI *)((BYTE *)found + sizeof(BOF_SPI_FULL));
        for (i = 0; i < (int)found->NumberOfThreads && shown < max; i++, th++) {
            DWORD tid = (DWORD)(ULONG_PTR)th->ClientId.UniqueThread;
            ULONG_PTR start = (ULONG_PTR)th->StartAddress;
            ULONG_PTR teb = 0;
            HANDLE ht;
            unsigned long long cpu = 0;

            if (th->KernelTime.QuadPart > 0 && th->UserTime.QuadPart > 0)
                cpu = (unsigned long long)((th->KernelTime.QuadPart +
                                            th->UserTime.QuadPart) / 10000);
            else if (th->KernelTime.QuadPart > 0)
                cpu = (unsigned long long)(th->KernelTime.QuadPart / 10000);
            else if (th->UserTime.QuadPart > 0)
                cpu = (unsigned long long)(th->UserTime.QuadPart / 10000);

            ht = KERNEL32$OpenThread(0x0040 /* THREAD_QUERY_INFORMATION */,
                                     FALSE, tid);
            if (ht) {
                BOF_TBI tbi;
                ULONG ret = 0;
                bof_memzero(&tbi, sizeof(tbi));
                if (NTDLL$NtQueryInformationThread(ht, 0, &tbi, sizeof(tbi),
                                                   &ret) >= 0)
                    teb = (ULONG_PTR)tbi.TebBaseAddress;
                KERNEL32$CloseHandle(ht);
            }

            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-8lu 0x%016llx %-13s %-18s %-10llu %-6ld 0x%016llx%s\n",
                         (unsigned long)tid, (unsigned long long)start,
                         bof_thread_state_name(th->ThreadState),
                         bof_wait_reason_name(th->WaitReason), cpu,
                         (long)th->BasePriority, (unsigned long long)teb,
                         (start && imgs.n && !in_image(&imgs, start))
                             ? "  [!] unbacked" : "");
            shown++;
        }
    }

    if (hp) KERNEL32$CloseHandle(hp);
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d thread(s) shown / %lu reported\n",
                 shown, (unsigned long)found->NumberOfThreads);
}
