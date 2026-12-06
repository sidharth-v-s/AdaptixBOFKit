/*
 * bof-netscaler-check
 *
 * Detect Citrix / NetScaler (ADC) components on a host.  Citrix gateways and
 * the Workspace client are frequently present on jump hosts and can expose
 * credential material (StoreFront, SSON, Receiver cache) or an internet-facing
 * management surface.
 *
 * The check is intentionally read-only: installed services, uninstall
 * entries, directories and known binaries.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const char *UNINSTALL =
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

struct marker { const char *name; const char *label; };

static const struct marker services[] = {
    {"CitrixCredentialHandler", "Citrix credential handler"},
    {"CitrixReceiver", "Citrix Receiver"},
    {"CitrixWorkspace", "Citrix Workspace"},
    {"CitrixDesktopService", "Citrix Desktop Service"},
    {"CitrixPNA", "Citrix PNA"},
    {"CitrixDsm", "Citrix DSM"},
    {"NetScaler", "NetScaler"},
    {"NSClient", "NetScaler client"},
    {"AGSService", "NetScaler Gateway service"},
    {"AGM", "NetScaler Gateway management"},
    {"CtxSvcHost", "Citrix service host"}
};

static const char *paths[] = {
    "C:\\Program Files\\Citrix",
    "C:\\Program Files (x86)\\Citrix",
    "C:\\ProgramData\\Citrix",
    "C:\\Program Files\\Citrix\\NetScaler",
    "C:\\Program Files (x86)\\Citrix\\NetScaler",
    "C:\\Program Files\\Citrix\\Receiver",
    "C:\\Program Files (x86)\\Citrix\\Receiver",
    "C:\\Program Files\\Citrix\\ICA Client",
    "C:\\Program Files (x86)\\Citrix\\ICA Client",
    "C:\\ProgramData\\Citrix\\Receiver",
    "C:\\Users\\Public\\Citrix"
};

static int has_token(const char *s, const char *tok)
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

static void check_service(const char *name, const char *label)
{
    SC_HANDLE scm, svc;
    SERVICE_STATUS_PROCESS sp;
    DWORD need = 0;

    scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return;
    svc = ADVAPI32$OpenServiceA(scm, name, SERVICE_QUERY_STATUS);
    if (svc) {
        bof_memzero(&sp, sizeof(sp));
        if (ADVAPI32$QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                          (LPBYTE)&sp, sizeof(sp), &need))
            BeaconPrintf(CALLBACK_OUTPUT, "  [svc] %-34s %s\n", name,
                         sp.dwCurrentState == SERVICE_RUNNING ? "RUNNING" :
                         sp.dwCurrentState == SERVICE_STOPPED ? "STOPPED" : "OTHER");
        else
            BeaconPrintf(CALLBACK_OUTPUT, "  [svc] %-34s present\n", name);
        BeaconPrintf(CALLBACK_OUTPUT, "        %s\n", label);
        ADVAPI32$CloseServiceHandle(svc);
    }
    ADVAPI32$CloseServiceHandle(scm);
}

static void scan_uninstall(void)
{
    HKEY key;
    LONG rc;
    DWORD i;
    int hits = 0;

    rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, UNINSTALL, 0,
                                KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) return;

    for (i = 0;; i++) {
        char sub[256], name[512];
        DWORD nlen = sizeof(sub);
        rc = ADVAPI32$RegEnumKeyExA(key, i, sub, &nlen, NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (bof_reg_str(HKEY_LOCAL_MACHINE, UNINSTALL, sub, name, sizeof(name)) == 0)
            continue;
        /* read DisplayName from the subkey */
        {
            HKEY k2;
            char full[512];
            DWORD type = 0, size = sizeof(name);
            bof_strncpy(full, UNINSTALL, sizeof(full));
            bof_strncat(full, "\\", sizeof(full) - bof_strlen(full) - 1);
            bof_strncat(full, sub, sizeof(full) - bof_strlen(full) - 1);
            if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, full, 0,
                                       KEY_READ | 0x0100, &k2) == ERROR_SUCCESS) {
                if (ADVAPI32$RegQueryValueExA(k2, "DisplayName", NULL, &type,
                                              (LPBYTE)name, &size) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ)) {
                    name[sizeof(name) - 1] = 0;
                    if (has_token(name, "citrix") || has_token(name, "netscaler")) {
                        BeaconPrintf(CALLBACK_OUTPUT, "  [app] %s\n", name);
                        hits++;
                    }
                }
                ADVAPI32$RegCloseKey(k2);
            }
        }
    }
    ADVAPI32$RegCloseKey(key);
    if (!hits)
        BeaconPrintf(CALLBACK_OUTPUT, "  [app] no Citrix/NetScaler uninstall entry\n");
}

void go(char *args, int alen)
{
    DWORD i;
    int hits = 0;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ Citrix / NetScaler ================\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[services]\n");
    for (i = 0; i < sizeof(services) / sizeof(services[0]); i++)
        check_service(services[i].name, services[i].label);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[installed applications]\n");
    scan_uninstall();

    BeaconPrintf(CALLBACK_OUTPUT, "\n[directories]\n");
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        DWORD a = KERNEL32$GetFileAttributesA(paths[i]);
        if (a != INVALID_FILE_ATTRIBUTES) {
            BeaconPrintf(CALLBACK_OUTPUT, "  %s%s\n", paths[i],
                         (a & FILE_ATTRIBUTE_DIRECTORY) ? "\\" : "");
            hits++;
        }
    }
    if (!hits)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no Citrix directories found)\n");

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] Citrix SSON/StoreFront configuration and the Receiver "
                 "credential cache are the usual follow-up targets\n");
}
