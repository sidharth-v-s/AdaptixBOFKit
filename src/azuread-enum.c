/*
 * bof-azuread-enum
 *
 * Short, interpreted view of the Entra ID (Azure AD) state of a host:
 * join type, tenant, enrollment provider and whether a primary refresh token
 * (PRT) is likely present.
 *
 * This complements bof-aadj-info (which dumps the raw keys).  Read-only.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const char *JOININFO = "SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\JoinInfo";
static const char *ENROLL   = "SOFTWARE\\Microsoft\\Enrollments";

static int has_text(const char *hay, const char *needle)
{
    int i, n = bof_strlen(needle);
    if (!hay || n <= 0) return 0;
    for (i = 0; hay[i]; i++) {
        int j = 0;
        while (j < n && hay[i + j]) {
            char a = hay[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
            j++;
        }
        if (j == n) return 1;
    }
    return 0;
}

static void dump_joininfo(void)
{
    HKEY key;
    DWORD i;
    int shown = 0;

    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, JOININFO, 0,
                               KEY_READ | 0x0100, &key) != ERROR_SUCCESS)
        return;

    for (i = 0;; i++) {
        char sub[256], full[512];
        DWORD slen = sizeof(sub);
        char tenant[256] = "", email[256] = "", idp[256] = "", devid[256] = "";

        if (ADVAPI32$RegEnumKeyExA(key, i, sub, &slen, NULL, NULL,
                                   NULL, NULL) != ERROR_SUCCESS)
            break;
        bof_strncpy(full, JOININFO, sizeof(full));
        bof_strncat(full, "\\", sizeof(full) - bof_strlen(full) - 1);
        bof_strncat(full, sub, sizeof(full) - bof_strlen(full) - 1);
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "TenantId", tenant, sizeof(tenant));
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "UserEmail", email, sizeof(email));
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "IdpDomain", idp, sizeof(idp));
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "DeviceId", devid, sizeof(devid));
        BeaconPrintf(CALLBACK_OUTPUT, "  [join] user=%s idp=%s\n",
                     email[0] ? email : "(unknown)",
                     idp[0] ? idp : "(unknown)");
        BeaconPrintf(CALLBACK_OUTPUT, "         tenant=%s\n",
                     tenant[0] ? tenant : "(unknown)");
        if (devid[0])
            BeaconPrintf(CALLBACK_OUTPUT, "         device=%s\n", devid);
        shown++;
    }
    ADVAPI32$RegCloseKey(key);
    if (!shown)
        BeaconPrintf(CALLBACK_OUTPUT, "  no CloudDomainJoin\\JoinInfo entry\n");
}

static void dump_enroll(void)
{
    HKEY key;
    DWORD i;
    int aad = 0, mdm = 0;

    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, ENROLL, 0,
                               KEY_READ | 0x0100, &key) != ERROR_SUCCESS)
        return;

    for (i = 0;; i++) {
        char sub[256], full[512];
        DWORD slen = sizeof(sub);
        char url[1024] = "", provider[256] = "", state[64] = "";
        char tenant[256] = "", user[256] = "";

        if (ADVAPI32$RegEnumKeyExA(key, i, sub, &slen, NULL, NULL,
                                   NULL, NULL) != ERROR_SUCCESS)
            break;
        bof_strncpy(full, ENROLL, sizeof(full));
        bof_strncat(full, "\\", sizeof(full) - bof_strlen(full) - 1);
        bof_strncat(full, sub, sizeof(full) - bof_strlen(full) - 1);
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "DiscoveryServiceFullURL",
                    url, sizeof(url));
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "ProviderID", provider, sizeof(provider));
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "EnrollmentState", state, sizeof(state));
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "TenantId", tenant, sizeof(tenant));
        bof_reg_str(HKEY_LOCAL_MACHINE, full, "UserName", user, sizeof(user));

        if (has_text(url, "enrollment.manage.microsoft.com") ||
            has_text(provider, "MS DM Server") || has_text(provider, "AAD"))
            aad++;
        if (has_text(url, "manage.microsoft.com") || has_text(provider, "MDM"))
            mdm++;

        BeaconPrintf(CALLBACK_OUTPUT, "  [enroll] %s\n", sub);
        if (url[0])      BeaconPrintf(CALLBACK_OUTPUT, "           url=%s\n", url);
        if (provider[0]) BeaconPrintf(CALLBACK_OUTPUT, "           provider=%s\n", provider);
        if (state[0])    BeaconPrintf(CALLBACK_OUTPUT, "           state=%s\n", state);
        if (tenant[0])   BeaconPrintf(CALLBACK_OUTPUT, "           tenant=%s\n", tenant);
        if (user[0])     BeaconPrintf(CALLBACK_OUTPUT, "           user=%s\n", user);
    }
    ADVAPI32$RegCloseKey(key);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  summary: %d AAD-looking enrollment(s), %d MDM-looking\n",
                 aad, mdm);
}

void go(char *args, int alen)
{
    LPWSTR name = NULL;
    NETSETUP_JOIN_STATUS st = NetSetupUnknownStatus;
    DWORD prt = 0;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ Entra ID summary ================\n");

    if (NETAPI32$NetGetJoinInformation(NULL, &name, &st) == NERR_Success) {
        const char *s = "unknown";
        if (st == NetSetupDomainName) s = "domain-joined";
        else if (st == NetSetupWorkgroupName) s = "workgroup";
        else if (st == NetSetupUnjoined) s = "unjoined";
        BeaconPrintf(CALLBACK_OUTPUT, "join:   %s\n", s);
        if (name) {
            char n[512];
            bof_w2a(name, n, sizeof(n));
            BeaconPrintf(CALLBACK_OUTPUT, "name:   %s\n", n);
            NETAPI32$NetApiBufferFree(name);
        }
    }

    dump_joininfo();
    dump_enroll();

    /* TokenBroker / PRT indicators.  These are presence flags, not the PRT. */
    if (bof_reg_dword(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AAD",
                      "IsAADJoined", &prt) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "AAD joined flag: %lu\n", (unsigned long)prt);

    if (bof_reg_dword(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\JoinInfo",
                      "JoinType", &prt) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "JoinType: %lu\n", (unsigned long)prt);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] a joined host with a signed-in cloud user normally has a "
                 "PRT in the user's TokenBroker cache; extracting it needs the "
                 "user's DPAPI context\n");
}
