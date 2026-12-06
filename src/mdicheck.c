/*
 * bof-mdicheck
 *
 * Detect Microsoft Defender for Identity (MDI, formerly ATP) sensor
 * artifacts.  A domain controller that runs the MDI sensor reports process,
 * logon and replication activity, so recognising it before touching LSASS or
 * DCSync changes the operational decision.
 *
 * Checks: the Sense service, MDI processes, the ATP policy key and the
 * MsSecFlt filter driver.  Read-only.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const char *ATP = "SOFTWARE\\Microsoft\\Windows Defender Advanced Threat Protection";

static int ci_has(const char *s, const char *tok)
{
    int i, n = bof_strlen(tok);
    if (!s || n <= 0) return 0;
    for (i = 0; s[i]; i++) {
        int j = 0;
        while (j < n && s[i + j]) {
            char a = s[i + j], b = tok[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
            j++;
        }
        if (j == n) return 1;
    }
    return 0;
}

static void proc_scan(void)
{
    static const char *names[] = {
        "MsSense.exe", "SenseIR.exe", "SenseNdr.exe", "SenseCncProxy.exe",
        "MsMpEng.exe", "MpCmdRun.exe"
    };
    HANDLE snap;
    PROCESSENTRY32 pe;
    int found = 0;
    DWORD i;

    snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    bof_memzero(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (KERNEL32$Process32First(snap, &pe)) {
        do {
            for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
                if (bof_stricmp(pe.szExeFile, names[i]) == 0) {
                    BeaconPrintf(CALLBACK_OUTPUT, "  [proc] %-20s pid %lu\n",
                                 pe.szExeFile, (unsigned long)pe.th32ProcessID);
                    found++;
                }
            }
        } while (KERNEL32$Process32Next(snap, &pe));
    }
    KERNEL32$CloseHandle(snap);
    if (!found)
        BeaconPrintf(CALLBACK_OUTPUT, "  [proc] no MDI/Defender process found\n");
}

static void svc(const char *name)
{
    SC_HANDLE scm, s;
    SERVICE_STATUS_PROCESS sp;
    DWORD need = 0;
    scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return;
    s = ADVAPI32$OpenServiceA(scm, name, SERVICE_QUERY_STATUS);
    if (s) {
        bof_memzero(&sp, sizeof(sp));
        BeaconPrintf(CALLBACK_OUTPUT, "  [svc] %-20s %s\n", name,
                     (ADVAPI32$QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO,
                                                    (LPBYTE)&sp, sizeof(sp), &need) &&
                      sp.dwCurrentState == SERVICE_RUNNING) ? "RUNNING" : "present");
        ADVAPI32$CloseServiceHandle(s);
    }
    ADVAPI32$CloseServiceHandle(scm);
}

static void regstr(const char *label, const char *value)
{
    char b[1024];
    if (bof_reg_str(HKEY_LOCAL_MACHINE, ATP, value, b, sizeof(b)) == 0 && b[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s %s\n", label, b);
}

void go(char *args, int alen)
{
    DWORD onboarding = 0, sense = 0;
    char buf[1024];
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ Defender for Identity ================\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[services]\n");
    svc("Sense");
    svc("MsSense");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[processes]\n");
    proc_scan();

    BeaconPrintf(CALLBACK_OUTPUT, "\n[onboarding / policy]\n");
    regstr("Onboarding state", "OnboardingState");
    regstr("Org ID", "OrgId");
    regstr("Tenant ID", "TenantId");
    regstr("Sense is running", "SenseIsRunning");
    regstr("Last telemetry", "LastTelemetry");
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, ATP, "OnboardingState", &onboarding) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s %lu%s\n", "OnboardingState",
                     (unsigned long)onboarding, onboarding == 1 ? " (onboarded)" : "");
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, ATP, "SenseIsRunning", &sense) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s %lu\n", "SenseIsRunning",
                     (unsigned long)sense);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[filter driver]\n");
    if (bof_reg_str(HKEY_LOCAL_MACHINE,
                    "SYSTEM\\CurrentControlSet\\Services\\MsSecFlt", "ImagePath",
                    buf, sizeof(buf)) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  MsSecFlt: %s\n", buf);
    else
        BeaconPrintf(CALLBACK_OUTPUT, "  MsSecFlt: not registered\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[assessment]\n");
    if (ci_has(buf, "mssecflt") || sense || onboarding)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [!] MDI sensor indicators present; DCSync/LSASS access "
                     "is likely to be reported\n");
    else
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  no strong MDI indicator found (absence is not proof)\n");
}
