/*
 * bof-wdstatus <no arguments>
 *
 * Microsoft Defender posture from the registry, without WMI or PowerShell:
 *
 *   service        WinDefend start type and image path
 *   core           DisableAntiSpyware / DisableAntiVirus and policy overrides
 *   real-time      every real-time protection toggle
 *   cloud          MAPS/SpyNet reporting and sample submission consent
 *   tamper         TamperProtection feature values
 *   signatures     AV/AS engine + signature versions and age in days
 *   ASR            Attack Surface Reduction rule IDs and states
 *   exclusions     configured path/extension/process exclusions
 *
 * This is the "what is actually configured" view; bof-edrrecon gives the
 * quicker EDR product overview.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

#define WD_KEY       "SOFTWARE\\Microsoft\\Windows Defender"
#define WD_POLICY    "SOFTWARE\\Policies\\Microsoft\\Windows Defender"
#define WD_RTP       "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection"
#define WD_RTP_POL   "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection"
#define WD_SPYNET    "SOFTWARE\\Microsoft\\Windows Defender\\Spynet"
#define WD_FEATURES  "SOFTWARE\\Microsoft\\Windows Defender\\Features"
#define WD_FEAT_POL  "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Features"
#define WD_SIG       "SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates"
#define WD_NIS       "SOFTWARE\\Microsoft\\Windows Defender\\NIS\\Consumers\\IPS"
#define WD_ASR       "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules"

static int dword_any(HKEY root, const char *sub, const char *val, DWORD *out)
{
    if (bof_reg_dword(root, sub, val, out) == 0) return 1;
    *out = 0xffffffff;
    return 0;
}

static void show_toggle(const char *label, HKEY root, const char *sub,
                        const char *val)
{
    DWORD v;
    if (!dword_any(root, sub, val, &v)) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-38s : <not set>\n", label);
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "  %-38s : %lu (%s)\n",
                 label, (unsigned long)v,
                 (v == 0) ? "enabled/off-not-set" : "SET ON/disabled");
}

static void show_str(const char *label, HKEY root, const char *sub,
                     const char *val)
{
    char buf[512];
    if (bof_reg_str(root, sub, val, buf, sizeof(buf)) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  %-38s : %s\n", label, buf);
    else
        BeaconPrintf(CALLBACK_OUTPUT, "  %-38s : <not set>\n", label);
}

static unsigned long long newest_sig_time(void)
{
    static const char *names[] = {
        "mpavbase.vdm", "mpasbase.vdm", "mpavdlta.vdm", "mpasdlta.vdm", NULL
    };
    const char *root = "C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\*";
    WIN32_FIND_DATAA fd;
    HANDLE h;
    unsigned long long newest = 0;

    h = KERNEL32$FindFirstFileA(root, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char dir[1024];
        int i;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (bof_strcmp(fd.cFileName, ".") == 0 ||
            bof_strcmp(fd.cFileName, "..") == 0) continue;
        for (i = 0; names[i]; i++) {
            char path[1024];
            HANDLE fh;
            FILETIME write;
            unsigned long long v;
            bof_snprintf(path, sizeof(path),
                         "C:\\ProgramData\\Microsoft\\Windows Defender\\"
                         "Definition Updates\\%s\\%s", fd.cFileName, names[i]);
            fh = KERNEL32$CreateFileA(path, 0,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE |
                                      FILE_SHARE_DELETE,
                                      NULL, OPEN_EXISTING, 0, NULL);
            if (fh == INVALID_HANDLE_VALUE) continue;
            bof_memzero(&write, sizeof(write));
            if (KERNEL32$GetFileTime(fh, NULL, NULL, &write)) {
                v = ((unsigned long long)write.dwHighDateTime << 32) |
                    write.dwLowDateTime;
                if (v > newest) newest = v;
            }
            KERNEL32$CloseHandle(fh);
        }
        (void)dir;
    } while (KERNEL32$FindNextFileA(h, &fd));
    KERNEL32$FindClose(h);
    return newest;
}

static int age_days(unsigned long long then)
{
    FILETIME ft;
    SYSTEMTIME st;
    unsigned long long now;

    if (!then) return -1;
    ft.dwLowDateTime = (DWORD)(then & 0xffffffffULL);
    ft.dwHighDateTime = (DWORD)(then >> 32);
    if (!KERNEL32$FileTimeToSystemTime(&ft, &st)) return -1;
    {
        FILETIME nft;
        KERNEL32$GetSystemTime(&st);
        KERNEL32$SystemTimeToFileTime(&st, &nft);
        now = ((unsigned long long)nft.dwHighDateTime << 32) |
              nft.dwLowDateTime;
    }
    if (now <= then) return 0;
    return (int)((now - then) / (86400ULL * 10000000ULL));
}

static void service_status(void)
{
    DWORD start = 0xffffffff;
    BeaconPrintf(CALLBACK_OUTPUT, "[service] WinDefend\n");
    if (bof_reg_dword(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Services\\WinDefend",
                      "Start", &start) == 0) {
        const char *s = "?";
        switch (start) {
        case 0: s = "boot"; break;
        case 1: s = "system"; break;
        case 2: s = "auto"; break;
        case 3: s = "manual"; break;
        case 4: s = "DISABLED"; break;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "  start type                            : %lu (%s)\n",
                     (unsigned long)start, s);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [!] WinDefend service key is missing\n");
    }
    show_str("image path", HKEY_LOCAL_MACHINE,
             "SYSTEM\\CurrentControlSet\\Services\\WinDefend", "ImagePath");
}

static void exclusions(void)
{
    struct { const char *sub; const char *label; } keys[] = {
        { "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", "paths" },
        { "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions", "extensions" },
        { "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes", "processes" },
    };
    int i;
    BeaconPrintf(CALLBACK_OUTPUT, "\n[exclusions]\n");
    for (i = 0; i < 3; i++)
        bof_reg_dump_values(HKEY_LOCAL_MACHINE, keys[i].sub, 64);
}

void go(char *args, int alen)
{
    DWORD v;
    unsigned long long sigtime;
    int days;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ Defender status ================\n");
    service_status();

    BeaconPrintf(CALLBACK_OUTPUT, "\n[core]\n");
    show_toggle("DisableAntiSpyware (machine)", HKEY_LOCAL_MACHINE,
                WD_KEY, "DisableAntiSpyware");
    show_toggle("DisableAntiVirus (machine)", HKEY_LOCAL_MACHINE,
                WD_KEY, "DisableAntiVirus");
    show_toggle("DisableAntiSpyware (policy)", HKEY_LOCAL_MACHINE,
                WD_POLICY, "DisableAntiSpyware");
    show_toggle("DisableAntiVirus (policy)", HKEY_LOCAL_MACHINE,
                WD_POLICY, "DisableAntiVirus");
    show_toggle("PassiveMode", HKEY_LOCAL_MACHINE, WD_KEY, "PassiveMode");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[real-time protection]\n");
    show_toggle("DisableRealtimeMonitoring", HKEY_LOCAL_MACHINE,
                WD_RTP, "DisableRealtimeMonitoring");
    show_toggle("DisableBehaviorMonitoring", HKEY_LOCAL_MACHINE,
                WD_RTP, "DisableBehaviorMonitoring");
    show_toggle("DisableIOAVProtection", HKEY_LOCAL_MACHINE,
                WD_RTP, "DisableIOAVProtection");
    show_toggle("DisableScriptScanning", HKEY_LOCAL_MACHINE,
                WD_RTP, "DisableScriptScanning");
    show_toggle("DisableOnAccessProtection", HKEY_LOCAL_MACHINE,
                WD_RTP, "DisableOnAccessProtection");
    show_toggle("DisableScanOnRealtimeEnable", HKEY_LOCAL_MACHINE,
                WD_RTP, "DisableScanOnRealtimeEnable");
    show_toggle("RTP policy override", HKEY_LOCAL_MACHINE,
                WD_RTP_POL, "DisableRealtimeMonitoring");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[cloud / MAPS]\n");
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, WD_SPYNET, "SpynetReporting", &v) == 0) {
        const char *s = v == 0 ? "disabled" : (v == 1 ? "basic" :
                         (v == 2 ? "advanced" : "?"));
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-38s : %lu (%s)\n", "SpynetReporting",
                     (unsigned long)v, s);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-38s : <not set>\n", "SpynetReporting");
    }
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, WD_SPYNET,
                      "SubmitSamplesConsent", &v) == 0) {
        const char *s = "?";
        switch (v) {
        case 0: s = "always prompt"; break;
        case 1: s = "send safe samples"; break;
        case 2: s = "never send"; break;
        case 3: s = "send all samples"; break;
        }
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-38s : %lu (%s)\n", "SubmitSamplesConsent",
                     (unsigned long)v, s);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-38s : <not set>\n", "SubmitSamplesConsent");
    }
    show_toggle("MAPSReporting", HKEY_LOCAL_MACHINE,
                WD_SPYNET, "MAPSReporting");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[tamper protection]\n");
    show_toggle("TamperProtection", HKEY_LOCAL_MACHINE,
                WD_FEATURES, "TamperProtection");
    show_toggle("TamperProtection (policy)", HKEY_LOCAL_MACHINE,
                WD_FEAT_POL, "TamperProtection");
    show_toggle("TamperProtectionSource", HKEY_LOCAL_MACHINE,
                WD_FEATURES, "TamperProtectionSource");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[signatures]\n");
    show_str("AV signature version", HKEY_LOCAL_MACHINE,
             WD_SIG, "AVSignatureVersion");
    show_str("AS signature version", HKEY_LOCAL_MACHINE,
             WD_SIG, "ASSignatureVersion");
    show_str("engine version", HKEY_LOCAL_MACHINE,
             WD_SIG, "EngineVersion");
    show_str("AM engine version", HKEY_LOCAL_MACHINE,
             WD_SIG, "AMEngineVersion");
    show_toggle("signature update interval", HKEY_LOCAL_MACHINE,
                WD_SIG, "SignatureUpdateInterval");

    sigtime = newest_sig_time();
    days = age_days(sigtime);
    if (days >= 0)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-38s : %d day(s)%s\n", "newest definition file age",
                     days, days > 7 ? "  [!] stale signatures" : "");
    else
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-38s : unknown (definition folder unreadable)\n",
                     "newest definition file age");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[network inspection]\n");
    show_toggle("IPS Disable", HKEY_LOCAL_MACHINE, WD_NIS, "Disable");
    show_toggle("IPS policy Disable", HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\NIS\\Consumers\\IPS",
                "Disable");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[ASR rules]\n");
    if (bof_reg_dump_values(HKEY_LOCAL_MACHINE, WD_ASR, 64) < 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no ASR rule key)\n");

    exclusions();

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] value 0 usually means the protection is enabled; a "
                 "policy value overrides the machine value\n");
}
