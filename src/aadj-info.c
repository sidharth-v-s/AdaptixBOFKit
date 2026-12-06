/*
 * bof-aadj-info
 *
 * Dump the local Microsoft Entra ID (Azure AD) join state from the registry.
 * On a hybrid or cloud-only joined host the tenant, device and user
 * identifiers are stored under CloudDomainJoin and the Enrollments key.
 *
 * This is the raw detail view (all subkeys and values); bof-azuread-enum is
 * the short interpreted summary.  Read-only.
 *
 * None of these values are credentials; the PRT itself lives in an encrypted
 * per-user cache and is not read here.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const char *JOININFO = "SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\JoinInfo";
static const char *ENROLL   = "SOFTWARE\\Microsoft\\Enrollments";
static const char *WPJ      = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WorkplaceJoin";
static const char *AAD      = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AAD";

static void join_type(void)
{
    LPWSTR name = NULL;
    NETSETUP_JOIN_STATUS st = NetSetupUnknownStatus;

    if (NETAPI32$NetGetJoinInformation(NULL, &name, &st) == NERR_Success) {
        const char *s = "unknown";
        switch (st) {
        case NetSetupDomainName: s = "domain-joined"; break;
        case NetSetupWorkgroupName: s = "workgroup"; break;
        case NetSetupUnjoined: s = "unjoined"; break;
        case NetSetupUnknownStatus: s = "unknown"; break;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "  %-22s %s\n", "join type", s);
        if (name) {
            char n[512];
            bof_w2a(name, n, sizeof(n));
            BeaconPrintf(CALLBACK_OUTPUT, "  %-22s %s\n", "join name", n);
            NETAPI32$NetApiBufferFree(name);
        }
    }
}

void go(char *args, int alen)
{
    int n;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ Entra ID / AAD join ================\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[join]\n");
    join_type();

    BeaconPrintf(CALLBACK_OUTPUT, "\n[CloudDomainJoin\\JoinInfo]\n");
    n = bof_reg_list_subkeys(HKEY_LOCAL_MACHINE, JOININFO, 16, 0);
    if (n < 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (key not present)\n");
    else if (n == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (empty)\n");
    else {
        HKEY key;
        if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, JOININFO, 0,
                                   KEY_READ | 0x0100, &key) == ERROR_SUCCESS) {
            DWORD i;
            for (i = 0;; i++) {
                char sub[256];
                DWORD slen = sizeof(sub);
                char full[512];
                if (ADVAPI32$RegEnumKeyExA(key, i, sub, &slen, NULL, NULL,
                                           NULL, NULL) != ERROR_SUCCESS)
                    break;
                BeaconPrintf(CALLBACK_OUTPUT, "  [%s]\n", sub);
                bof_strncpy(full, JOININFO, sizeof(full));
                bof_strncat(full, "\\", sizeof(full) - bof_strlen(full) - 1);
                bof_strncat(full, sub, sizeof(full) - bof_strlen(full) - 1);
                bof_reg_dump_values(HKEY_LOCAL_MACHINE, full, 32);
            }
            ADVAPI32$RegCloseKey(key);
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[Enrollments]\n");
    n = bof_reg_list_subkeys(HKEY_LOCAL_MACHINE, ENROLL, 16, 0);
    if (n < 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (key not present)\n");
    else if (n == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (empty)\n");
    else {
        HKEY key;
        if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, ENROLL, 0,
                                   KEY_READ | 0x0100, &key) == ERROR_SUCCESS) {
            DWORD i;
            for (i = 0;; i++) {
                char sub[256];
                DWORD slen = sizeof(sub);
                char full[512];
                if (ADVAPI32$RegEnumKeyExA(key, i, sub, &slen, NULL, NULL,
                                           NULL, NULL) != ERROR_SUCCESS)
                    break;
                BeaconPrintf(CALLBACK_OUTPUT, "  [%s]\n", sub);
                bof_strncpy(full, ENROLL, sizeof(full));
                bof_strncat(full, "\\", sizeof(full) - bof_strlen(full) - 1);
                bof_strncat(full, sub, sizeof(full) - bof_strlen(full) - 1);
                bof_reg_dump_values(HKEY_LOCAL_MACHINE, full, 24);
            }
            ADVAPI32$RegCloseKey(key);
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[WorkplaceJoin]\n");
    if (bof_reg_dump_values(HKEY_LOCAL_MACHINE, WPJ, 32) < 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (key not present)\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[AAD client]\n");
    if (bof_reg_dump_values(HKEY_LOCAL_MACHINE, AAD, 24) < 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (key not present)\n");

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] tenant/device IDs above identify the cloud tenant; "
                 "the PRT is not stored in these keys\n");
}
