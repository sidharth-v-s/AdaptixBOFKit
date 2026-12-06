/*
 * bof-drivermap
 *
 * Map the loaded kernel drivers and flag known BYOVD candidates.  Unlike
 * bof-vulndrivers (SCM registry view), this reads SystemModuleInformation
 * from the kernel, so it shows what is actually loaded in memory along with
 * image base, size and on-disk path.
 *
 * Read-only.  No admin rights are required for SystemModuleInformation on
 * current Windows, though some builds zero the path for low integrity.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "syshelp.h"

static const char *vuln_names[] = {
    "dbutil_2_3", "gdrv", "iqvw64e", "rtcore64", "msio64", "msio32",
    "asio3", "asio2", "aswarkpot", "aswarpot", "winio", "winring0",
    "physmem", "dbgv", "kslk", "gmer", "eedr", "kprocesshacker",
    "cpuz", "nvflash", "atszio", "elrawdsk", "mhyprot", "mhyprot2",
    "mhyprot3", "wsdm", "inpoutx64", "inpout32", "speedfan", "piddrv",
    "ntiolib", "viragt64", "bs_def64", "bs_rci", "kis", "klif", "tmxpflt"
};

static int looks_vuln(const char *path)
{
    char low[512];
    int i;

    bof_strncpy(low, path ? path : "", sizeof(low));
    for (i = 0; low[i]; i++)
        if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    for (i = 0; i < (int)(sizeof(vuln_names) / sizeof(vuln_names[0])); i++)
        if (bof_strstr(low, vuln_names[i])) return 1;
    return 0;
}

void go(char *args, int alen)
{
    void *buf = NULL;
    ULONG len = 0, i;
    NTSTATUS st;
    BOF_SYSTEM_MODULE_INFO *mi;
    int hits = 0;

    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ loaded kernel modules ================\n");

    st = bof_nt_si(11 /* SystemModuleInformation */, &buf, &len);
    if (st < 0 || !buf) {
        bof_error_ntstatus("SystemModuleInformation", st,
                           "cannot enumerate loaded kernel modules");
        return;
    }
    mi = (BOF_SYSTEM_MODULE_INFO *)buf;
    if (!mi->ModulesCount || mi->ModulesCount > 4096) {
        BeaconPrintf(CALLBACK_ERROR, "unexpected module count %lu\n",
                     (unsigned long)mi->ModulesCount);
        KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
        return;
    }

    for (i = 0; i < mi->ModulesCount; i++) {
        BOF_SYSTEM_MODULE *m = &mi->Modules[i];
        const char *name = m->ImageName;
        int vuln = looks_vuln(name);

        BeaconPrintf(CALLBACK_OUTPUT, "  %-40s base=%p size=0x%lx%s\n",
                     name, m->ImageBase, (unsigned long)m->ImageSize,
                     vuln ? "  [!] known-vulnerable name" : "");
        if (vuln) hits++;
    }

    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
    BeaconPrintf(CALLBACK_OUTPUT, "\nModules: %lu, vulnerable-name matches: %d\n",
                 (unsigned long)mi->ModulesCount, hits);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] a name match is a lead, not proof; confirm the loaded "
                 "version and its IOCTL surface\n");
}
