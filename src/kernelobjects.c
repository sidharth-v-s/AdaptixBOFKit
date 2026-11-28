/*
 * bof-kernelobjects
 *
 * Kernel object counts by type.  First tries SystemObjectTypesInformation;
 * if that class is unavailable, falls back to SystemExtendedHandleInformation
 * and counts handles by ObjectTypeIndex.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "syshelp.h"

typedef struct {
    ULONG_PTR Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} BOF_HANDLE_ENTRY;

typedef struct {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    BOF_HANDLE_ENTRY Handles[1];
} BOF_HANDLE_INFO;

static void type_name(const BOF_OBJECTTYPE_INFO *t, char *out, int outsz)
{
    int n, i;
    out[0] = 0;
    if (!t->TypeName.buf || !t->TypeName.len) return;
    n = t->TypeName.len / 2;
    if (n > outsz - 1) n = outsz - 1;
    for (i = 0; i < n; i++) {
        wchar_t c = t->TypeName.buf[i];
        out[i] = (c > 0 && c < 0x80) ? (char)c : '?';
    }
    out[n] = 0;
}

static int by_types(void)
{
    void *buf = NULL;
    ULONG len = 0;
    NTSTATUS st = bof_nt_si(0x39 /* SystemObjectTypesInformation */, &buf, &len);
    BOF_OBJECTTYPE_INFO *t;

    if (st < 0 || !buf) return -1;
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-6s %-32s %-12s %s\n",
                 "Type", "Name", "Objects", "Handles");
    t = (BOF_OBJECTTYPE_INFO *)buf;
    for (;;) {
        char name[128];
        type_name(t, name, sizeof(name));
        BeaconPrintf(CALLBACK_OUTPUT, "  %-6lu %-32s %-12lu %lu\n",
                     (unsigned long)t->TypeIndex,
                     name[0] ? name : "?",
                     (unsigned long)t->NumberOfObjects,
                     (unsigned long)t->NumberOfHandles);
        if (!t->NextEntryOffset) break;
        t = (BOF_OBJECTTYPE_INFO *)((BYTE *)t + t->NextEntryOffset);
    }
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
    return 0;
}

static void by_handles(void)
{
    void *buf = NULL;
    ULONG len = 0;
    NTSTATUS st = bof_nt_si(0x40 /* SystemExtendedHandleInformation */,
                            &buf, &len);
    BOF_HANDLE_INFO *hi;
    ULONG_PTR counts[256];
    ULONG_PTR n, i;

    if (st < 0 || !buf) {
        bof_error_ntstatus("SystemObjectTypesInformation/SystemExtendedHandleInformation",
                           st, "cannot query kernel object information");
        return;
    }
    bof_memzero(counts, sizeof(counts));
    hi = (BOF_HANDLE_INFO *)buf;
    n = hi->NumberOfHandles;
    for (i = 0; i < n; i++) {
        USHORT idx = hi->Handles[i].ObjectTypeIndex;
        if (idx < 256) counts[idx]++;
    }
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-6s %-32s %s\n", "Type", "Name", "Handles");
    for (i = 0; i < 256; i++) {
        if (counts[i])
            BeaconPrintf(CALLBACK_OUTPUT, "  %-6llu type#%-27llu %llu\n",
                         (unsigned long long)i, (unsigned long long)i,
                         (unsigned long long)counts[i]);
    }
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %llu handle(s) counted\n",
                 (unsigned long long)n);
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

void go(char *args, int alen)
{
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ kernel object inventory ================\n");
    if (by_types() != 0) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] SystemObjectTypesInformation unavailable; "
                     "falling back to handle counts\n\n");
        by_handles();
    }
}
