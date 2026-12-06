/*
 * bof-wsus-check
 *
 * Inspect the local Windows Update / WSUS configuration.  A domain GPO that
 * points clients at an HTTP (not HTTPS) WSUS server, combined with a weak
 * transport or an attacker-controlled server, is a classic privilege
 * escalation path.
 *
 * Read-only, no network traffic.  Reads both the policy keys (what the client
 * is told to do) and the client keys (what it last used).
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const char *WU_POLICY = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate";
static const char *WU_AU     = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU";
static const char *WU_CLIENT = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate";

static void sv(const char *label, const char *key, const char *value)
{
    char b[1024];
    if (bof_reg_str(HKEY_LOCAL_MACHINE, key, value, b, sizeof(b)) == 0 && b[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  %-28s %s\n", label, b);
}

static void dv(const char *label, const char *key, const char *value)
{
    DWORD d;
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, key, value, &d) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  %-28s %lu\n", label,
                     (unsigned long)d);
}

static int insecure_url(const char *u)
{
    int i;
    char low[1024];
    if (!u || !u[0]) return 0;
    bof_strncpy(low, u, sizeof(low));
    for (i = 0; low[i]; i++)
        if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    if (bof_strncmp(low, "https://", 8) == 0) return 0;
    if (bof_strncmp(low, "http://", 7) == 0) return 1;
    return 1; /* no scheme: still plaintext/ambiguous */
}

void go(char *args, int alen)
{
    char server[1024] = "", status[1024] = "";
    DWORD au = 0, use = 0;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ WSUS / Windows Update ================\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[policy: WindowsUpdate]\n");
    sv("WUServer", WU_POLICY, "WUServer");
    sv("WUStatusServer", WU_POLICY, "WUStatusServer");
    sv("Target group", WU_POLICY, "TargetGroup");
    dv("Target group enabled", WU_POLICY, "TargetGroupEnabled");
    dv("No internet WU", WU_POLICY, "DoNotConnectToWindowsUpdateInternetLocations");
    dv("Set proxy behavior", WU_POLICY, "SetProxyBehaviorForUpdateDetection");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[policy: Automatic Updates]\n");
    dv("UseWUServer", WU_AU, "UseWUServer");
    dv("NoAutoUpdate", WU_AU, "NoAutoUpdate");
    dv("AUOptions", WU_AU, "AUOptions");
    dv("DetectionFrequency", WU_AU, "DetectionFrequency");
    dv("DetectionFrequencyEnabled", WU_AU, "DetectionFrequencyEnabled");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[client state]\n");
    sv("Last WU server", WU_CLIENT, "WUServer");
    sv("Last status server", WU_CLIENT, "WUStatusServer");
    sv("Last detected", WU_CLIENT, "LastWaitTimeout");
    sv("Account domain SID", WU_CLIENT, "AccountDomainSid");
    sv("Ping ID", WU_CLIENT, "PingID");

    bof_reg_str(HKEY_LOCAL_MACHINE, WU_POLICY, "WUServer", server, sizeof(server));
    bof_reg_str(HKEY_LOCAL_MACHINE, WU_POLICY, "WUStatusServer", status, sizeof(status));
    bof_reg_dword(HKEY_LOCAL_MACHINE, WU_AU, "UseWUServer", &use);
    bof_reg_dword(HKEY_LOCAL_MACHINE, WU_AU, "AUOptions", &au);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[assessment]\n");
    if (!server[0]) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  no policy WUServer: client may use Microsoft Update\n");
    } else if (insecure_url(server)) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [!] WUServer is not HTTPS: %s\n", server);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      an on-path attacker can serve updates / metadata\n");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  WUServer uses HTTPS: %s\n", server);
    }
    if (use)
        BeaconPrintf(CALLBACK_OUTPUT, "  UseWUServer is enabled (clients only use WSUS)\n");
    if (au == 4)
        BeaconPrintf(CALLBACK_OUTPUT, "  AUOptions=4 (auto download and schedule install)\n");
    if (status[0] && insecure_url(status))
        BeaconPrintf(CALLBACK_OUTPUT, "  [!] WUStatusServer is not HTTPS: %s\n", status);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] check whether the WSUS hostname resolves to an internal "
                 "server and whether its certificate is validated\n");
}
