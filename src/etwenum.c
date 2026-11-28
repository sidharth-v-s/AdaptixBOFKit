/*
 * bof-etwenum
 *
 * Enumerate ETW from the consumer side:
 *
 *   QueryAllTracesW      every active trace session, its logger name, mode
 *                        flags and kernel enable flags
 *   EnumerateTraceGuids  every registered provider and whether it is enabled
 *
 * Known provider GUIDs (Sysmon, Defender, AMSI, PowerShell, Kernel-Process,
 * Threat-Intelligence, ...) are named and flagged, because an EDR that is
 * consuming those providers is exactly what an operator wants to see.
 *
 * QueryAllTraces normally needs local admin; EnumerateTraceGuids works
 * without it on modern Windows.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

typedef struct {
    GUID guid;
    const char *name;
} known_provider;

static const known_provider known[] = {
    { { 0x5770385f, 0xc22a, 0x43e0, { 0xbf,0x4c,0x06,0xf5,0x69,0x8f,0xfb,0xd9 } },
      "Sysmon" },
    { { 0xf4e1897c, 0xbb5d, 0x5668, { 0xf1,0xd8,0x04,0x0f,0x4d,0x8d,0xd3,0x44 } },
      "Microsoft-Windows-Threat-Intelligence" },
    { { 0x2a576b87, 0x09a7, 0x520e, { 0xc2,0x1a,0x49,0x42,0xf0,0x27,0x1d,0x67 } },
      "Microsoft-Antimalware-Scan-Interface" },
    { { 0x11cd958a, 0xc507, 0x4ef3, { 0xb3,0xf2,0x5f,0xd9,0xdf,0xbd,0x2c,0x78 } },
      "Microsoft-Windows-Windows Defender" },
    { { 0x54849625, 0x5478, 0x4994, { 0xa5,0xba,0x3e,0x3b,0x03,0x28,0xc3,0x0d } },
      "Microsoft-Windows-Security-Auditing" },
    { { 0xa0c1853b, 0x5c40, 0x4b15, { 0x87,0x66,0x3c,0xf1,0xc5,0x8f,0x98,0x5a } },
      "Microsoft-Windows-PowerShell" },
    { { 0x22fb2cd6, 0x0e7b, 0x422b, { 0xa0,0xc7,0x2f,0xad,0x1f,0xd0,0xe7,0x16 } },
      "Microsoft-Windows-Kernel-Process" },
    { { 0xedd08927, 0x9cc4, 0x4e65, { 0xb9,0x70,0xc2,0x56,0x0f,0xb5,0xc2,0x89 } },
      "Microsoft-Windows-Kernel-File" },
    { { 0x7dd42a49, 0x5329, 0x4832, { 0x8d,0xfd,0x43,0xd9,0x79,0x15,0x3a,0x88 } },
      "Microsoft-Windows-Kernel-Network" },
    { { 0x70eb4f03, 0xc1de, 0x4f73, { 0xa0,0x51,0x33,0xd1,0x3d,0x54,0x13,0xbd } },
      "Microsoft-Windows-Kernel-Registry" },
    { { 0x1418ef04, 0xb0b4, 0x4623, { 0xbf,0x7e,0xf7,0x4c,0xe7,0xdc,0xd6,0x44 } },
      "Microsoft-Windows-WMI-Activity" },
    { { 0x1c95126e, 0x7eea, 0x49a9, { 0xa3,0xfe,0xa3,0x78,0xb0,0x3d,0xdb,0x4d } },
      "Microsoft-Windows-DNS-Client" },
    { { 0x2f07e2ee, 0x15db, 0x40f1, { 0x90,0xef,0x9d,0x7b,0xa2,0x82,0x18,0x8a } },
      "Microsoft-Windows-TCPIP" },
};

static int guid_eq(const GUID *a, const GUID *b)
{
    return a->Data1 == b->Data1 && a->Data2 == b->Data2 &&
           a->Data3 == b->Data3 &&
           bof_memcmp(a->Data4, b->Data4, 8) == 0;
}

static const char *provider_name(const GUID *g)
{
    int i;
    for (i = 0; i < (int)(sizeof(known) / sizeof(known[0])); i++)
        if (guid_eq(g, &known[i].guid)) return known[i].name;
    return NULL;
}

static void guid_str(const GUID *g, char *out)
{
    char *p = out;
    int i;
    *p++ = '{';
    bof_hex(g->Data1, 8, p); p += 8; *p++ = '-';
    bof_hex(g->Data2, 4, p); p += 4; *p++ = '-';
    bof_hex(g->Data3, 4, p); p += 4; *p++ = '-';
    for (i = 0; i < 2; i++) { bof_hex(g->Data4[i], 2, p); p += 2; }
    *p++ = '-';
    for (i = 2; i < 8; i++) { bof_hex(g->Data4[i], 2, p); p += 2; }
    *p++ = '}'; *p = 0;
}

static void mode_str(ULONG mode, char *out, int outsz)
{
    int first = 1;
    out[0] = 0;
#define M(bit, name) do { \
        if (mode & (bit)) { \
            if (!first) bof_strncat(out, "|", outsz - bof_strlen(out) - 1); \
            bof_strncat(out, name, outsz - bof_strlen(out) - 1); first = 0; \
        } \
    } while (0)
    M(0x00000100, "REAL_TIME");
    M(0x00000200, "DELAYED");
    M(0x00000400, "BUFFERED");
    M(0x00000800, "PRIVATE_LOGGER");
    M(0x00002000, "PRIVATE_INPROC");
    M(0x00004000, "INDEPENDENT");
    M(0x01000000, "USE_PAGED");
    M(0x02000000, "SYSTEM_LOGGER");
    M(0x04000000, "SECURE");
    M(0x08000000, "INDEPENDENT_SESSION");
    M(0x10000000, "NO_PER_PROC");
#undef M
    if (first) bof_strncpy(out, "-", outsz);
}

static void kernel_flags(ULONG f, char *out, int outsz)
{
    int first = 1;
    out[0] = 0;
#define K(bit, name) do { \
        if (f & (bit)) { \
            if (!first) bof_strncat(out, "|", outsz - bof_strlen(out) - 1); \
            bof_strncat(out, name, outsz - bof_strlen(out) - 1); first = 0; \
        } \
    } while (0)
    K(0x00000001, "PROCESS");
    K(0x00000002, "THREAD");
    K(0x00000004, "IMAGE_LOAD");
    K(0x00000010, "FILE_IO");
    K(0x00000020, "DISK_IO");
    K(0x00000100, "PAGE_FAULTS");
    K(0x00010000, "NETWORK");
    K(0x00020000, "REGISTRY");
    K(0x00040000, "PROFILING");
    K(0x00100000, "FILE_IO_INIT");
    K(0x00400000, "DISPATCHER");
    K(0x00800000, "SYMBOLIC");
#undef K
    if (first) bof_strncpy(out, "-", outsz);
}

static void sessions(void)
{
    enum { MAXS = 64 };
    BYTE *block = NULL;
    PEVENT_TRACE_PROPERTIES *props = NULL;
    ULONG count = 0, i;
    ULONG rc;
    const ULONG bufsz = 0x4000;

    block = (BYTE *)KERNEL32$VirtualAlloc(NULL, bufsz * MAXS,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    props = (PEVENT_TRACE_PROPERTIES *)KERNEL32$VirtualAlloc(NULL,
                sizeof(PEVENT_TRACE_PROPERTIES *) * MAXS,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!block || !props) goto done;

    for (i = 0; i < MAXS; i++) {
        PEVENT_TRACE_PROPERTIES p = (PEVENT_TRACE_PROPERTIES)(block + bufsz * i);
        bof_memzero(p, bufsz);
        p->Wnode.BufferSize = bufsz;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        p->LogFileNameOffset = 0;
        props[i] = p;
    }

    rc = ADVAPI32$QueryAllTracesW(props, MAXS, &count);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("QueryAllTraces", rc,
                        "active ETW sessions need admin/Performance Log Users");
        goto done;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[active ETW sessions] %lu\n",
                 (unsigned long)count);
    for (i = 0; i < count; i++) {
        PEVENT_TRACE_PROPERTIES p = props[i];
        const char *name = (const char *)p + p->LoggerNameOffset;
        char mode[256], flags[256];

        mode_str(p->LogFileMode, mode, sizeof(mode));
        kernel_flags(p->EnableFlags, flags, sizeof(flags));
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  logger=%-36s id=%-4llu mode=%s\n",
                     name[0] ? name : "(unnamed)",
                     (unsigned long long)p->Wnode.HistoricalContext, mode);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      flags=%s  events=%lu lost=%lu realtime-lost=%lu\n",
                     flags, (unsigned long)p->EventsLost,
                     (unsigned long)p->LogBuffersLost,
                     (unsigned long)p->RealTimeBuffersLost);
    }

done:
    if (block) KERNEL32$VirtualFree(block, 0, MEM_RELEASE);
    if (props) KERNEL32$VirtualFree(props, 0, MEM_RELEASE);
}

static void providers(void)
{
    enum { MAXP = 2048 };
    BYTE *block = NULL;
    TRACE_GUID_PROPERTIES **arr = NULL;
    ULONG count = 0, i, rc, enabled = 0, unknown = 0;

    block = (BYTE *)KERNEL32$VirtualAlloc(NULL, 64 * MAXP,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    arr = (TRACE_GUID_PROPERTIES **)KERNEL32$VirtualAlloc(NULL,
                sizeof(TRACE_GUID_PROPERTIES *) * MAXP,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!block || !arr) goto done;
    for (i = 0; i < MAXP; i++) {
        arr[i] = (TRACE_GUID_PROPERTIES *)(block + 64 * i);
        bof_memzero(arr[i], 64);
    }

    rc = ADVAPI32$EnumerateTraceGuids(arr, MAXP, &count);
    if (rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA) {
        bof_error_win32("EnumerateTraceGuids", rc,
                        "provider enumeration failed");
        goto done;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[enabled ETW providers] %lu\n", (unsigned long)count);
    for (i = 0; i < count; i++) {
        TRACE_GUID_PROPERTIES *p = arr[i];
        const char *name;
        char g[64];
        if (!p->IsEnable) continue;
        name = provider_name(&p->Guid);
        guid_str(&p->Guid, g);
        if (name) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-42s logger=%-4lu level=%lu flags=0x%08lx\n",
                         name, (unsigned long)p->LoggerId,
                         (unsigned long)p->EnableLevel,
                         (unsigned long)p->EnableFlags);
        } else {
            if (unknown < 40)
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  %-42s logger=%-4lu level=%lu flags=0x%08lx\n",
                             g, (unsigned long)p->LoggerId,
                             (unsigned long)p->EnableLevel,
                             (unsigned long)p->EnableFlags);
            unknown++;
        }
        enabled++;
    }
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %lu enabled; %lu not in the known-provider table%s\n",
                 (unsigned long)enabled, (unsigned long)unknown,
                 unknown > 40 ? " (first 40 shown)" : "");
    if (!enabled)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [*] no enabled providers; EDR telemetry may be "
                     "kernel-only or private\n");

done:
    if (block) KERNEL32$VirtualFree(block, 0, MEM_RELEASE);
    if (arr) KERNEL32$VirtualFree(arr, 0, MEM_RELEASE);
}

void go(char *args, int alen)
{
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ ETW sessions and providers ================\n");
    sessions();
    providers();
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] a provider that is enabled but has no session is "
                 "normal; session mode/flags show what is actually collected\n");
}
