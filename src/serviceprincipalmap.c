/*
 * bof-serviceprincipalmap
 *
 * Map every registered SPN back to its account and host, with the timestamps
 * that matter for Kerberoasting targeting:
 *
 *   - account sAMAccountName / DN / objectClass
 *   - all servicePrincipalName values and the host parsed out of each
 *   - pwdLastSet          (long-lived service passwords are the best targets)
 *   - lastLogonTimestamp  (is the account actually in use?)
 *   - userAccountControl  (disabled / no-password-expiry flags)
 *
 * This is targeting intel, not a roast: no ticket is requested and no hash is
 * printed.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

typedef struct {
    char host[128];
} host_seen;

static unsigned long long parse_u64(const char *s)
{
    unsigned long long v = 0;
    if (!s) return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (unsigned)(*s - '0');
        s++;
    }
    return v;
}

/* service/host[:port][/...] -> host */
static void spn_host(const char *spn, char *out, int outsz)
{
    const char *p = bof_strchr(spn, '/');
    int n = 0;
    out[0] = 0;
    if (!p) return;
    p++;
    while (*p && *p != ':' && *p != '/' && n < outsz - 1)
        out[n++] = *p++;
    out[n] = 0;
}

static int remember_host(host_seen *seen, int n, const char *host)
{
    int i;
    for (i = 0; i < n; i++)
        if (bof_stricmp(seen[i].host, host) == 0) return n;
    if (n < 128) {
        bof_strncpy(seen[n].host, host, sizeof(seen[n].host));
        return n + 1;
    }
    return n;
}

static void ft_field(const char *label, const char *raw)
{
    unsigned long long v = parse_u64(raw);
    char when[32];
    if (!raw || !raw[0]) {
        BeaconPrintf(CALLBACK_OUTPUT, "    %-18s : -\n", label);
        return;
    }
    if (!v) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "    %-18s : 0 (never / must change at next logon)\n", label);
        return;
    }
    bof_ft_str(v, when, sizeof(when));
    BeaconPrintf(CALLBACK_OUTPUT, "    %-18s : %s\n", label, when);
}

void go(char *args, int alen)
{
    LDAP *ld;
    ULONG err = 0, rc;
    char base[512] = "";
    LDAPMessage *res = NULL;
    PCHAR attrs[9];
    char filter[] =
        "(&(servicePrincipalName=*)"
        "(|(objectClass=user)(objectClass=computer)))";
    host_seen seen[128];
    int nhosts = 0, accounts = 0, spns = 0;

    (void)args; (void)alen;

    ld = bof_ldap_open_ex(&err);
    if (!ld) {
        bof_error_ldap("ldap_init/bind", err,
                       "cannot reach or authenticate to a domain controller");
        return;
    }
    if (bof_ldap_default_nc_ex(ld, base, sizeof(base), &err) != 0) {
        bof_error_ldap("read defaultNamingContext", err,
                       "cannot determine the domain naming context");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    attrs[0] = "servicePrincipalName";
    attrs[1] = "sAMAccountName";
    attrs[2] = "userPrincipalName";
    attrs[3] = "distinguishedName";
    attrs[4] = "objectClass";
    attrs[5] = "pwdLastSet";
    attrs[6] = "lastLogonTimestamp";
    attrs[7] = "userAccountControl";
    attrs[8] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE, filter,
                                    attrs, 0, NULL, NULL, NULL, 0, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("ldap_search(servicePrincipalName)", rc,
                       "SPNs are not readable with this token");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ SPN to host map ================\n");
    if (res) {
        LDAPMessage *e;
        for (e = WLDAP32$ldap_first_entry(ld, res); e;
             e = WLDAP32$ldap_next_entry(ld, e)) {
            char sam[256] = "", upn[256] = "", dn[1024] = "";
            char pwd[64] = "", last[64] = "", uac[64] = "";
            struct berval **vals;
            ULONG n, i;

            bof_ldap_get_str(ld, e, "sAMAccountName", sam, sizeof(sam));
            bof_ldap_get_str(ld, e, "userPrincipalName", upn, sizeof(upn));
            bof_ldap_get_str(ld, e, "distinguishedName", dn, sizeof(dn));
            bof_ldap_get_str(ld, e, "pwdLastSet", pwd, sizeof(pwd));
            bof_ldap_get_str(ld, e, "lastLogonTimestamp", last, sizeof(last));
            bof_ldap_get_str(ld, e, "userAccountControl", uac, sizeof(uac));

            BeaconPrintf(CALLBACK_OUTPUT, "\n[%s] %s\n",
                         sam[0] ? sam : "(no sAMAccountName)",
                         upn[0] ? upn : "");
            if (dn[0]) BeaconPrintf(CALLBACK_OUTPUT, "    dn                : %s\n", dn);
            if (uac[0])
                BeaconPrintf(CALLBACK_OUTPUT, "    accountControl     : %s%s%s\n",
                             uac,
                             (parse_u64(uac) & 0x0002) ? " [disabled]" : "",
                             (parse_u64(uac) & 0x10000) ? " [no-expiry]" : "");
            ft_field("pwdLastSet", pwd);
            ft_field("lastLogonTimestamp", last);

            vals = WLDAP32$ldap_get_values_lenA(ld, e, "servicePrincipalName");
            n = vals ? WLDAP32$ldap_count_values_len(vals) : 0;
            if (n > 64) n = 64;
            for (i = 0; i < n; i++) {
                char spn[512], host[128];
                ULONG len = vals[i]->bv_len < sizeof(spn) - 1
                                ? vals[i]->bv_len : sizeof(spn) - 1;
                bof_memcpy(spn, vals[i]->bv_val, len);
                spn[len] = 0;
                spn_host(spn, host, sizeof(host));
                BeaconPrintf(CALLBACK_OUTPUT, "    spn %-46s host=%s\n",
                             spn, host[0] ? host : "-");
                if (host[0]) nhosts = remember_host(seen, nhosts, host);
                spns++;
            }
            if (vals) WLDAP32$ldap_value_free_len(vals);
            accounts++;
        }
        WLDAP32$ldap_msgfree(res);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d account(s), %d SPN(s), %d host(s)\n",
                 accounts, spns, nhosts);
    if (nhosts) {
        int i;
        BeaconPrintf(CALLBACK_OUTPUT, "[*] hosts:\n");
        for (i = 0; i < nhosts; i++)
            BeaconPrintf(CALLBACK_OUTPUT, "    %s\n", seen[i].host);
    }
    if (!accounts)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] no SPN-bearing user/computer objects were returned\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] long pwdLastSet + recent lastLogonTimestamp = best "
                 "Kerberoasting candidate\n");
    WLDAP32$ldap_unbind(ld);
}
