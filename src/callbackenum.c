/*
 * bof-callbackenum
 *
 * Kernel callback enumeration from user mode has a hard limit: the routine
 * arrays (PspCreateProcessNotifyRoutine, PspLoadImageNotifyRoutine,
 * CmCallbackList, ...) are not exposed by any API and reading them needs a
 * kernel primitive.  This BOF maps what is observable without one:
 *
 *   - the \Callback object-manager directory, which contains one entry per
 *     registered callback type (PsSetCreateProcessNotifyRoutine,
 *     PsSetCreateThreadNotifyRoutine, PsSetLoadImageNotifyRoutine,
 *     CmRegisterCallback, ...)
 *   - loaded kernel modules whose names match known EDR/AV/filter drivers
 *
 * The output is a shortlist of what to inspect further, not the callback
 * addresses themselves.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "objhelp.h"
#include "syshelp.h"

static int edr_like(const char *name)
{
    static const char *words[] = {
        "edr", "wd", "msmpeng", "defender", "wdfilter", "wdboot", "wdnis",
        "csagent", "csdevice", "crowdstrike", "carbonblack", "cbk", "cbfs",
        "sentinel", "druva", "symc", "srtsp", "symefa", "eamonm", "ehdrv",
        "epfw", "eset", "trufos", "hmpalert", "sophos", "tmxpflt", "tmevt",
        "mfe", "mcafee", "savapi", "atc.sys", "psepfilter", "elastic",
        "winio", "bdsandbox", "ksecdd", "cng", "ci.dll", "clfs", "bindflt",
        "cldflt", "wcifs", "luafv", "fltmgr", "fileinfo"
    };
    char low[256];
    int i;
    bof_strncpy(low, name, sizeof(low));
    for (i = 0; low[i]; i++)
        if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    for (i = 0; i < (int)(sizeof(words) / sizeof(words[0])); i++)
        if (bof_strstr(low, words[i])) return 1;
    return 0;
}

static void callback_objects(void)
{
    int budget = 200;
    BeaconPrintf(CALLBACK_OUTPUT, "[\\Callback object directory]\n");
    if (bof_obj_list("\\Callback", 0, 1, &budget) < 0)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] \\Callback is not readable from this context\n");
    else
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] each entry is a callback type; the registered "
                     "routine addresses live in kernel memory\n");
}

static void kernel_modules(void)
{
    void *buf = NULL;
    ULONG len = 0;
    NTSTATUS st = bof_nt_si(11 /* SystemModuleInformation */, &buf, &len);
    BOF_SYSTEM_MODULE_INFO *mi;
    ULONG i, n, flagged = 0;

    if (st < 0 || !buf) {
        bof_error_ntstatus("SystemModuleInformation", st,
                           "the loaded kernel module list is unavailable");
        return;
    }
    mi = (BOF_SYSTEM_MODULE_INFO *)buf;
    n = mi->ModulesCount;
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[kernel modules matching EDR/security patterns] "
                 "(%lu loaded)\n", (unsigned long)n);
    for (i = 0; i < n; i++) {
        BOF_SYSTEM_MODULE *m = &mi->Modules[i];
        const char *name = m->ImageName;
        if (m->ModuleNameOffset < sizeof(m->ImageName))
            name = m->ImageName + m->ModuleNameOffset;
        if (!edr_like(name)) continue;
        BeaconPrintf(CALLBACK_OUTPUT, "  0x%016llx 0x%08lx  %s\n",
                     (unsigned long long)(ULONG_PTR)m->ImageBase,
                     (unsigned long)m->ImageSize, name);
        flagged++;
    }
    if (!flagged)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no name matched the EDR pattern list)\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %lu kernel module(s) flagged; a driver cannot be "
                 "confirmed to be watching callbacks by name alone\n",
                 (unsigned long)flagged);
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

void go(char *args, int alen)
{
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ kernel callback surface ================\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] no kernel memory is read; callback routines require a "
                 "driver or a kernel R/W primitive\n\n");
    callback_objects();
    kernel_modules();
}
