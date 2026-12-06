/*
 * bof-sccm-enum
 *
 * Detect a Microsoft Configuration Manager (SCCM/MECM) client and print the
 * values that matter for lateral movement: site code, management point,
 * assigned site, client version and cache directories.
 *
 * The client keeps most of this under HKLM\SOFTWARE\Microsoft\CCM.  A machine
 * that is co-managed or has the client installed but unassigned is useful
 * too, so the raw subkeys are listed when the well-known values are absent.
 *
 * Read-only.  Current user context; local admin is not required for HKLM
 * reads of the CCM keys.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const char *CCM = "SOFTWARE\\Microsoft\\CCM";
static const char *SMS = "SOFTWARE\\Microsoft\\SMS";

static void show(const char *label, const char *subkey, const char *value)
{
    char buf[1024];
    if (bof_reg_str(HKEY_LOCAL_MACHINE, subkey, value, buf, sizeof(buf)) == 0 && buf[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  %-22s %s\n", label, buf);
}

static void service_state(const char *name)
{
    SC_HANDLE scm, svc;
    SERVICE_STATUS_PROCESS sp;
    DWORD need = 0;

    scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return;
    svc = ADVAPI32$OpenServiceA(scm, name, SERVICE_QUERY_STATUS);
    if (!svc) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-22s not installed\n", name);
        ADVAPI32$CloseServiceHandle(scm);
        return;
    }
    bof_memzero(&sp, sizeof(sp));
    if (ADVAPI32$QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                      (LPBYTE)&sp, sizeof(sp), &need)) {
        const char *s = "?";
        switch (sp.dwCurrentState) {
        case SERVICE_RUNNING: s = "RUNNING"; break;
        case SERVICE_STOPPED: s = "STOPPED"; break;
        case SERVICE_START_PENDING: s = "START_PENDING"; break;
        case SERVICE_STOP_PENDING: s = "STOP_PENDING"; break;
        case SERVICE_PAUSED: s = "PAUSED"; break;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "  %-22s %s (pid %lu)\n", name, s,
                     (unsigned long)sp.dwProcessId);
    }
    ADVAPI32$CloseServiceHandle(svc);
    ADVAPI32$CloseServiceHandle(scm);
}

static void dir_state(const char *path)
{
    DWORD a = KERNEL32$GetFileAttributesA(path);
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY))
        BeaconPrintf(CALLBACK_OUTPUT, "  %-22s present\n", path);
}

void go(char *args, int alen)
{
    char buf[1024];
    DWORD d = 0;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ SCCM / MECM client ================\n");

    service_state("CcmExec");
    service_state("SMS Agent Host");
    service_state("ccmexec");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[client identity]\n");
    show("Site code", CCM, "SiteCode");
    show("Assigned site", CCM, "AssignedSiteCode");
    show("Management point", CCM, "ManagementPoint");
    show("Current MP", CCM, "CurrentManagementPoint");
    show("Client version", CCM, "ClientVersion");
    show("Agent version", CCM, "AgentVersion");
    show("Client type", CCM, "ClientType");
    show("Machine name", CCM, "MachineName");
    show("Last MP update", CCM, "LastMPServerName");

    if (bof_reg_str(HKEY_LOCAL_MACHINE, CCM, "ProvisioningMode",
                    buf, sizeof(buf)) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  %-22s %s\n", "Provisioning mode", buf);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[client policy / enrollment]\n");
    show("Enrollment state", "SOFTWARE\\Microsoft\\CCMSetup", "LastReconnectAttempt");
    show("Setup version", "SOFTWARE\\Microsoft\\CCMSetup", "LastInstallationSource");
    show("Setup source", "SOFTWARE\\Microsoft\\CCMSetup", "LastInstallationSource");
    show("Service name", "SOFTWARE\\Microsoft\\SMS\\Client", "ServiceName");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[SMS keys]\n");
    if (bof_reg_list_subkeys(HKEY_LOCAL_MACHINE, SMS, 24, 1) < 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no HKLM\\%s)\n", SMS);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[well-known directories]\n");
    dir_state("C:\\Windows\\CCM");
    dir_state("C:\\Windows\\ccmcache");
    dir_state("C:\\Windows\\CCMSetup");
    dir_state("C:\\Windows\\System32\\ccm");
    dir_state("C:\\ProgramData\\Microsoft\\CCM");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[WMI client health]\n");
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, CCM, "LastConfigChange", &d) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  %-22s 0x%lx\n", "LastConfigChange",
                     (unsigned long)d);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] assigned site + MP means the client can be abused for "
                 "policy/application delivery; check the cache and CCM logs\n");
}
