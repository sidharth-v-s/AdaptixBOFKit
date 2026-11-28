/*
 * bof-sysinfodump
 *
 * Low-level NtQuerySystemInformation sweep: basic, processor, performance,
 * time-of-day and loaded-kernel-module classes.  No WMI, no PowerShell.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "syshelp.h"

typedef struct {
    ULONG Reserved;
    ULONG TimerResolution;
    ULONG PageSize;
    ULONG NumberOfPhysicalPages;
    ULONG LowestPhysicalPageNumber;
    ULONG HighestPhysicalPageNumber;
    ULONG AllocationGranularity;
    ULONG_PTR MinimumUserAddress;
    ULONG_PTR MaximumUserAddress;
    ULONG_PTR KernelModeAddress;
    ULONG NumberOfProcessors;
    UCHAR ProcessorArchitecture;
    USHORT ProcessorLevel;
    USHORT ProcessorRevision;
} BOF_BASIC_INFO;

typedef struct {
    USHORT Architecture;
    USHORT Level;
    USHORT Revision;
    USHORT Reserved;
    ULONG ProcessorFeatureBits;
} BOF_PROCESSOR_INFO;

typedef struct {
    ULONG IdleProcessTime;
    ULONG IoReadTransferCount;
    ULONG IoWriteTransferCount;
    ULONG IoOtherTransferCount;
    ULONG IoReadOperationCount;
    ULONG IoWriteOperationCount;
    ULONG IoOtherOperationCount;
    ULONG AvailablePages;
    ULONG CommittedPages;
    ULONG CommitLimit;
    ULONG PeakCommitment;
    ULONG PageFaultCount;
    ULONG CopyOnWriteCount;
    ULONG TransitionCount;
    ULONG CacheTransitionCount;
    ULONG DemandZeroCount;
    ULONG PageReadCount;
    ULONG PageReadIoCount;
    ULONG CacheReadCount;
    ULONG CacheIoCount;
    ULONG DirtyPagesWriteCount;
    ULONG DirtyWriteIoCount;
    ULONG MappedPagesWriteCount;
    ULONG MappedWriteIoCount;
    ULONG PagedPoolPages;
    ULONG NonPagedPoolPages;
} BOF_PERF_INFO;

typedef struct {
    LARGE_INTEGER BootTime;
    LARGE_INTEGER SystemTime;
    LARGE_INTEGER TimeZoneBias;
    ULONG CurrentTimeZoneId;
    ULONG Reserved;
} BOF_TIME_INFO;

static void basic_info(void)
{
    void *buf = NULL;
    ULONG len = 0;
    NTSTATUS st = bof_nt_si(0, &buf, &len);
    BOF_BASIC_INFO *b;

    if (st < 0 || !buf) {
        bof_error_ntstatus("SystemBasicInformation", st,
                           "cannot query basic system information");
        return;
    }
    b = (BOF_BASIC_INFO *)buf;
    BeaconPrintf(CALLBACK_OUTPUT, "[basic]\n");
    BeaconPrintf(CALLBACK_OUTPUT, "  timer resolution : %lu (100ns)\n",
                 (unsigned long)b->TimerResolution);
    BeaconPrintf(CALLBACK_OUTPUT, "  page size        : %lu\n",
                 (unsigned long)b->PageSize);
    BeaconPrintf(CALLBACK_OUTPUT, "  physical pages   : %lu (%llu MB)\n",
                 (unsigned long)b->NumberOfPhysicalPages,
                 (unsigned long long)b->NumberOfPhysicalPages *
                 (unsigned long long)b->PageSize / (1024ULL * 1024ULL));
    BeaconPrintf(CALLBACK_OUTPUT, "  processors       : %lu arch=%u level=%u rev=%u\n",
                 (unsigned long)b->NumberOfProcessors,
                 (unsigned)b->ProcessorArchitecture,
                 (unsigned)b->ProcessorLevel, (unsigned)b->ProcessorRevision);
    BeaconPrintf(CALLBACK_OUTPUT, "  user address     : 0x%llx - 0x%llx\n",
                 (unsigned long long)b->MinimumUserAddress,
                 (unsigned long long)b->MaximumUserAddress);
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

static void processor_info(void)
{
    void *buf = NULL;
    ULONG len = 0;
    NTSTATUS st = bof_nt_si(1, &buf, &len);
    BOF_PROCESSOR_INFO *p;

    if (st < 0 || !buf) {
        bof_error_ntstatus("SystemProcessorInformation", st,
                           "cannot query processor information");
        return;
    }
    p = (BOF_PROCESSOR_INFO *)buf;
    BeaconPrintf(CALLBACK_OUTPUT, "[processor]\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  architecture=%u level=%u revision=%u features=0x%08lx\n",
                 (unsigned)p->Architecture, (unsigned)p->Level,
                 (unsigned)p->Revision, (unsigned long)p->ProcessorFeatureBits);
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

static void performance_info(void)
{
    void *buf = NULL;
    ULONG len = 0;
    NTSTATUS st = bof_nt_si(2, &buf, &len);
    BOF_PERF_INFO *p;

    if (st < 0 || !buf) {
        bof_error_ntstatus("SystemPerformanceInformation", st,
                           "cannot query performance information");
        return;
    }
    p = (BOF_PERF_INFO *)buf;
    BeaconPrintf(CALLBACK_OUTPUT, "[performance]\n");
    BeaconPrintf(CALLBACK_OUTPUT, "  available pages : %lu\n",
                 (unsigned long)p->AvailablePages);
    BeaconPrintf(CALLBACK_OUTPUT, "  committed pages : %lu  limit=%lu peak=%lu\n",
                 (unsigned long)p->CommittedPages,
                 (unsigned long)p->CommitLimit,
                 (unsigned long)p->PeakCommitment);
    BeaconPrintf(CALLBACK_OUTPUT, "  page faults     : %lu\n",
                 (unsigned long)p->PageFaultCount);
    BeaconPrintf(CALLBACK_OUTPUT, "  paged pool      : %lu pages\n",
                 (unsigned long)p->PagedPoolPages);
    BeaconPrintf(CALLBACK_OUTPUT, "  nonpaged pool   : %lu pages\n",
                 (unsigned long)p->NonPagedPoolPages);
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

static void time_info(void)
{
    void *buf = NULL;
    ULONG len = 0;
    NTSTATUS st = bof_nt_si(3, &buf, &len);
    BOF_TIME_INFO *t;
    char boot[32], now[32];

    if (st < 0 || !buf) {
        bof_error_ntstatus("SystemTimeOfDayInformation", st,
                           "cannot query time-of-day information");
        return;
    }
    t = (BOF_TIME_INFO *)buf;
    bof_ft_str((unsigned long long)t->BootTime.QuadPart, boot, sizeof(boot));
    bof_ft_str((unsigned long long)t->SystemTime.QuadPart, now, sizeof(now));
    BeaconPrintf(CALLBACK_OUTPUT, "[time]\n");
    BeaconPrintf(CALLBACK_OUTPUT, "  boot   : %s\n", boot);
    BeaconPrintf(CALLBACK_OUTPUT, "  system : %s\n", now);
    BeaconPrintf(CALLBACK_OUTPUT, "  tz bias: %lld min  id=%lu\n",
                 (long long)(t->TimeZoneBias.QuadPart / 600000000LL),
                 (unsigned long)t->CurrentTimeZoneId);
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

static void module_info(void)
{
    void *buf = NULL;
    ULONG len = 0;
    NTSTATUS st = bof_nt_si(11, &buf, &len);
    BOF_SYSTEM_MODULE_INFO *mi;
    ULONG i, n;

    if (st < 0 || !buf) {
        bof_error_ntstatus("SystemModuleInformation", st,
                           "cannot query kernel module information");
        return;
    }
    mi = (BOF_SYSTEM_MODULE_INFO *)buf;
    n = mi->ModulesCount;
    BeaconPrintf(CALLBACK_OUTPUT, "[kernel modules] %lu loaded\n",
                 (unsigned long)n);
    for (i = 0; i < n && i < 250; i++) {
        BOF_SYSTEM_MODULE *m = &mi->Modules[i];
        const char *name = m->ImageName;
        if (m->ModuleNameOffset < sizeof(m->ImageName))
            name = m->ImageName + m->ModuleNameOffset;
        BeaconPrintf(CALLBACK_OUTPUT, "  0x%016llx 0x%08lx  %s\n",
                     (unsigned long long)(ULONG_PTR)m->ImageBase,
                     (unsigned long)m->ImageSize, name);
    }
    if (n > 250) BeaconPrintf(CALLBACK_OUTPUT, "  ... %lu more\n",
                             (unsigned long)(n - 250));
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

void go(char *args, int alen)
{
    SYSTEM_INFO si;
    MEMORYSTATUSEX ms;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ low-level system snapshot ================\n");
    basic_info();
    processor_info();
    performance_info();
    time_info();
    module_info();

    bof_memzero(&si, sizeof(si));
    KERNEL32$GetSystemInfo(&si);
    BeaconPrintf(CALLBACK_OUTPUT, "[win32]\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  arch=%u processors=%lu page=0x%lx granularity=0x%lx\n",
                 (unsigned)si.wProcessorArchitecture,
                 (unsigned long)si.dwNumberOfProcessors,
                 (unsigned long)si.dwPageSize,
                 (unsigned long)si.dwAllocationGranularity);

    bof_memzero(&ms, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (KERNEL32$GlobalMemoryStatusEx(&ms)) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  memory: %llu MB total, %llu MB available, %lu%% used\n",
                     (unsigned long long)(ms.ullTotalPhys / (1024ULL * 1024ULL)),
                     (unsigned long long)(ms.ullAvailPhys / (1024ULL * 1024ULL)),
                     (unsigned long)ms.dwMemoryLoad);
    }
}
