/*
 * AdaptixBOFKit - NtQuerySystemInformation helpers and minimal x64 layouts.
 */
#ifndef ADAPTIX_SYSHELP_H
#define ADAPTIX_SYSHELP_H

#include <windows.h>
#include "bofdefs.h"
#include "helpers.h"

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

/* Grow the buffer until NtQuerySystemInformation accepts it. */
static inline NTSTATUS bof_nt_si(ULONG cls, void **out, ULONG *outlen)
{
    ULONG size = 1 << 20;
    BYTE *buf = NULL;
    NTSTATUS st = STATUS_INFO_LENGTH_MISMATCH;
    ULONG need = 0;
    int guard;

    *out = NULL;
    if (outlen) *outlen = 0;
    for (guard = 0; guard < 8; guard++) {
        buf = (BYTE *)KERNEL32$VirtualAlloc(NULL, size,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!buf) return (NTSTATUS)0xC0000017L;
        need = 0;
        st = NTDLL$NtQuerySystemInformation(cls, buf, size, &need);
        if (st != STATUS_INFO_LENGTH_MISMATCH) break;
        KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
        buf = NULL;
        if (need > size) size = need + 0x10000;
        else size += 0x10000;
    }
    if (st < 0 || !buf) {
        if (buf) KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
        return st;
    }
    *out = buf;
    if (outlen) *outlen = size;
    return st;
}

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    struct { USHORT len; USHORT max; PWSTR buf; } ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
} BOF_SPI_FULL;

typedef struct {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER WaitTime;
    PVOID StartAddress;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
} BOF_STI;

typedef struct {
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT ModuleNameOffset;
    char ImageName[256];
} BOF_SYSTEM_MODULE;

typedef struct {
    ULONG ModulesCount;
    BOF_SYSTEM_MODULE Modules[1];
} BOF_SYSTEM_MODULE_INFO;

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfObjects;
    ULONG NumberOfHandles;
    ULONG TypeIndex;
    ULONG InvalidAttributes;
    struct { ULONG GenericRead, GenericWrite, GenericExecute, GenericAll; } GenericMapping;
    ULONG ValidAccessMask;
    ULONG PoolType;
    UCHAR SecurityRequired;
    UCHAR Waitable;
    UCHAR NoAccessAllowed;
    UCHAR MaintenanceObject;
    UCHAR ProcessObject;
    UCHAR SupportsObjectType;
    struct { USHORT len; USHORT max; PWSTR buf; } TypeName;
} BOF_OBJECTTYPE_INFO;

static inline const char *bof_thread_state_name(ULONG s)
{
    switch (s) {
    case 0: return "Initialized";
    case 1: return "Ready";
    case 2: return "Running";
    case 3: return "Standby";
    case 4: return "Terminated";
    case 5: return "Waiting";
    case 6: return "Transition";
    case 7: return "DeferredReady";
    case 8: return "GateWait";
    }
    return "?";
}

static inline const char *bof_wait_reason_name(ULONG r)
{
    switch (r) {
    case 0:  return "Executive";
    case 1:  return "FreePage";
    case 2:  return "PageIn";
    case 3:  return "PoolAllocation";
    case 4:  return "DelayExecution";
    case 5:  return "Suspended";
    case 6:  return "UserRequest";
    case 7:  return "WrExecutive";
    case 8:  return "WrFreePage";
    case 9:  return "WrPageIn";
    case 10: return "WrPoolAllocation";
    case 11: return "WrDelayExecution";
    case 12: return "WrSuspended";
    case 13: return "WrUserRequest";
    case 14: return "WrEventPair";
    case 15: return "WrQueue";
    case 16: return "WrLpcReceive";
    case 17: return "WrLpcReply";
    case 18: return "WrVirtualMemory";
    case 19: return "WrPageOut";
    case 20: return "WrRendezvous";
    case 21: return "WrKeyedEvent";
    case 22: return "WrTerminated";
    case 23: return "WrProcessInSwap";
    case 24: return "WrCpuRateControl";
    case 25: return "WrCalloutStack";
    case 26: return "WrKernel";
    case 27: return "WrResource";
    case 28: return "WrPushLock";
    case 29: return "WrMutex";
    case 30: return "WrQuantumEnd";
    case 31: return "WrDispatchInt";
    case 32: return "WrPreempted";
    case 33: return "WrYieldExecution";
    case 34: return "WrFastMutex";
    case 35: return "WrGuardedMutex";
    case 36: return "WrRundown";
    case 37: return "WrAlertByThreadId";
    case 38: return "WrDeferredPreempt";
    }
    return "?";
}

#endif /* ADAPTIX_SYSHELP_H */
