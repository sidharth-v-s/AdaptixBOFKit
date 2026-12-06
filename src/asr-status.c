/*
 * asr-status [all|configured] - enumerate Windows Defender Attack Surface
 * Reduction rules, their local and policy enforcement state, and the source
 * of the effective setting.
 *
 * Values: 0=Disabled, 1=Block, 2=Audit, 6=Warn.  Policy values under the
 * Policies hive override the local Defender configuration.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

#define ASR_LOCAL  "SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules"
#define ASR_POLICY "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules"
#define ASR_LOCAL_MASTER  "SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR"
#define ASR_POLICY_MASTER "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR"

typedef struct {
    const char *guid;
    const char *name;
} asr_rule;

static const asr_rule asr_rules[] = {
    {"56A863A9-875E-4185-98A7-B882C64B5CE5", "Block abuse of exploited vulnerable signed drivers"},
    {"9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2", "Block credential stealing from LSASS"},
    {"E6DB77E5-3DF2-4CF1-B95A-636979351E5B", "Block persistence through WMI event subscription"},
    {"7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C", "Block Adobe Reader from creating child processes"},
    {"D4F940AB-401B-4EFC-AADC-AD5F3C50688A", "Block all Office applications from creating child processes"},
    {"BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550", "Block executable content from email client and webmail"},
    {"01443614-CD74-433A-B99E-2ECDC07BFC25", "Block executable files unless prevalence/age/trusted list"},
    {"5BEB7EFE-FD9A-4556-801D-275E5FFC04CC", "Block execution of potentially obfuscated scripts"},
    {"D3E037E1-3EB8-44C8-A917-57927947596D", "Block JavaScript/VBScript from launching downloaded content"},
    {"3B576869-A4EC-4529-8536-B80A7769E899", "Block Office applications from creating executable content"},
    {"75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84", "Block Office applications from injecting code into other processes"},
    {"26190899-1602-49E8-8B27-EB1D0A1CE869", "Block Office communication application from creating child processes"},
    {"D1E49AAC-8F56-4280-B9BA-993A6D77406C", "Block process creations from PSExec and WMI commands"},
    {"33DDEDF1-C6E0-47CB-833E-DE6133960387", "Block rebooting machine in Safe Mode"},
    {"B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4", "Block untrusted and unsigned processes from USB"},
    {"C0033C00-D16D-4114-A5A0-DC9B3A7D2CEB", "Block use of copied or impersonated system tools"},
    {"A8F5898E-1DC8-49A9-9878-85004B8A61E6", "Block webshell creation for servers"},
    {"92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B", "Block Win32 API calls from Office macros"},
    {"C1DB55AB-C21A-4637-BB3F-A12568109D35", "Use advanced protection against ransomware"},
};

static const char *mode_name(DWORD mode)
{
    switch (mode) {
    case 0: return "Disabled";
    case 1: return "Block";
    case 2: return "Audit";
    case 5: return "NotConfigured";
    case 6: return "Warn";
    }
    return "Unknown";
}

/* Return 1 when the value exists (DWORD or numeric string). */
static int reg_mode(HKEY root, const char *subkey, const char *name, DWORD *out)
{
    char s[64];
    if (bof_reg_dword(root, subkey, name, out) == 0) return 1;
    if (bof_reg_str(root, subkey, name, s, sizeof(s)) == 0) {
        *out = (DWORD)bof_atoi(s);
        return 1;
    }
    return 0;
}

static int key_exists(HKEY root, const char *subkey)
{
    HKEY key = NULL;
    LONG rc = ADVAPI32$RegOpenKeyExA(root, subkey, 0, KEY_READ | 0x0100, &key);
    if (rc == ERROR_SUCCESS) {
        ADVAPI32$RegCloseKey(key);
        return 1;
    }
    return 0;
}

static int known_rule(const char *name)
{
    int i;
    for (i = 0; i < (int)(sizeof(asr_rules) / sizeof(asr_rules[0])); i++) {
        if (bof_stricmp(name, asr_rules[i].guid) == 0) return 1;
    }
    return 0;
}

/* Print values that are not in the built-in rule table (e.g. new rules). */
static void unknown_rules(HKEY root, const char *subkey, const char *source,
                          int configured_only)
{
    HKEY key = NULL;
    DWORD index = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(root, subkey, 0, KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) return;

    for (;;) {
        char name[256];
        BYTE data[64];
        DWORD nlen = sizeof(name), dlen = sizeof(data), type = 0;
        DWORD mode = 0;

        rc = ADVAPI32$RegEnumValueA(key, index++, name, &nlen, NULL, &type,
                                    data, &dlen);
        if (rc != ERROR_SUCCESS) break;
        name[sizeof(name) - 1] = 0;
        if (known_rule(name)) continue;

        if (type == REG_DWORD && dlen >= 4) {
            mode = *(DWORD *)data;
        } else if ((type == REG_SZ || type == REG_EXPAND_SZ) && dlen > 0) {
            char s[64];
            DWORD n = dlen < sizeof(s) - 1 ? dlen : sizeof(s) - 1;
            bof_memcpy(s, data, n);
            s[n] = 0;
            mode = (DWORD)bof_atoi(s);
        }
        if (configured_only && mode == 0) continue;

        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-12s %-38s [%s] (unrecognised rule)\n",
                     mode_name(mode), name, source);
    }
    ADVAPI32$RegCloseKey(key);
}

static void master_switch(void)
{
    DWORD v;

    if (bof_reg_dword(HKEY_LOCAL_MACHINE, ASR_LOCAL_MASTER,
                      "ExploitGuard_ASR_Rules", &v) == 0) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  local master switch : %s (ExploitGuard_ASR_Rules=%lu)\n",
                     v ? "enabled" : "disabled", (unsigned long)v);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  local master switch : not set\n");
    }
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, ASR_POLICY_MASTER,
                      "ExploitGuard_ASR_Rules", &v) == 0) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  policy master switch: %s (ExploitGuard_ASR_Rules=%lu)\n",
                     v ? "enabled" : "disabled", (unsigned long)v);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  policy master switch: not set\n");
    }
}

void go(char *args, int alen)
{
    datap parser;
    char *mode = NULL;
    int mlen = 0, configured_only = 0, i, configured = 0;
    int local_key, policy_key;

    BeaconDataParse(&parser, args, alen);
    mode = BeaconDataExtract(&parser, &mlen);
    if (mode && bof_stricmp(mode, "configured") == 0) configured_only = 1;

    BeaconPrintf(CALLBACK_OUTPUT, "[*] Windows Defender ASR rule status\n");
    master_switch();

    local_key = key_exists(HKEY_LOCAL_MACHINE, ASR_LOCAL);
    policy_key = key_exists(HKEY_LOCAL_MACHINE, ASR_POLICY);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  local rule key      : %s\n",
                 local_key ? ASR_LOCAL : "<not present>");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  policy rule key     : %s\n",
                 policy_key ? ASR_POLICY : "<not present>");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n  %-14s %-38s %-12s %s\n",
                 "EFFECTIVE", "RULE GUID", "SOURCE", "NAME");

    for (i = 0; i < (int)(sizeof(asr_rules) / sizeof(asr_rules[0])); i++) {
        DWORD local = 0, policy = 0;
        int have_local, have_policy, effective;
        const char *source;

        have_local = reg_mode(HKEY_LOCAL_MACHINE, ASR_LOCAL,
                              asr_rules[i].guid, &local);
        have_policy = reg_mode(HKEY_LOCAL_MACHINE, ASR_POLICY,
                               asr_rules[i].guid, &policy);

        if (have_policy) {
            effective = (int)policy;
            source = "Policy";
        } else if (have_local) {
            effective = (int)local;
            source = "Local";
        } else {
            effective = -1;
            source = "-";
        }

        if (configured_only && effective < 0) continue;
        if (effective >= 0) configured++;

        if (effective < 0) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-14s %-38s %-12s %s\n",
                         "Not configured", asr_rules[i].guid, source,
                         asr_rules[i].name);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-14s %-38s %-12s %s\n",
                         mode_name((DWORD)effective), asr_rules[i].guid,
                         source, asr_rules[i].name);
            if (have_policy && have_local && local != policy) {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  %-14s %-38s %-12s local=%s overridden by policy\n",
                             "", "", "", mode_name(local));
            }
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] Rule values outside the built-in table:\n");
    unknown_rules(HKEY_LOCAL_MACHINE, ASR_LOCAL, "Local", configured_only);
    unknown_rules(HKEY_LOCAL_MACHINE, ASR_POLICY, "Policy", configured_only);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] Configured rules: %d of %d known\n",
                 configured,
                 (int)(sizeof(asr_rules) / sizeof(asr_rules[0])));
    if (!configured) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[!] No ASR rules are configured. Defender may still be "
                     "using the default block mode for some rules.\n");
    }
}
