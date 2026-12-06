/*
 * bof-spraycheck
 *
 * Read the domain account-lockout policy and the current bad-password state
 * before attempting password spraying.  The domainDNS object exposes the
 * lockout threshold/duration/observation window; user objects expose
 * badPwdCount and lockoutTime.
 *
 * Read-only LDAP with the current user's credentials.  Requires only the
 * default authenticated-user read rights.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

static void val(LDAP *ld, LDAPMessage *e, const char *attr, const char *label)
{
    struct berval **v = WLDAP32$ldap_get_values_lenA(ld, e, (PCHAR)attr);
    if (v && v[0]) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-28s %.*s\n", label,
                     (int)v[0]->bv_len, v[0]->bv_val);
        WLDAP32$ldap_value_free_len(v);
    }
}

static void policy(LDAP *ld, const char *base)
{
    LDAPMessage *res = NULL, *e;
    PCHAR attrs[10];
    ULONG rc;
    int i;

    attrs[0] = "lockoutThreshold";
    attrs[1] = "lockoutDuration";
    attrs[2] = "lockoutObservationWindow";
    attrs[3] = "minPwdLength";
    attrs[4] = "pwdHistoryLength";
    attrs[5] = "maxPwdAge";
    attrs[6] = "minPwdAge";
    attrs[7] = "msDS-PasswordSettingsPrecedence";
    attrs[8] = "distinguishedName";
    attrs[9] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_BASE,
                                    "(objectClass=domainDNS)", attrs, 0, NULL,
                                    NULL, NULL, 1, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("domainDNS search", rc,
                       "cannot read the domain lockout policy");
        return;
    }
    e = WLDAP32$ldap_first_entry(ld, res);
    if (e) {
        static const char *names[] = {
            "lockoutThreshold", "lockoutDuration", "lockoutObservationWindow",
            "minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge",
            "msDS-PasswordSettingsPrecedence"
        };
        for (i = 0; i < 8; i++)
            val(ld, e, names[i], names[i]);
    }
    WLDAP32$ldap_msgfree(res);
}

static void users(LDAP *ld, const char *base)
{
    LDAPMessage *res = NULL, *e;
    PCHAR attrs[6];
    ULONG rc;
    int count = 0;

    attrs[0] = "sAMAccountName";
    attrs[1] = "badPwdCount";
    attrs[2] = "lockoutTime";
    attrs[3] = "userAccountControl";
    attrs[4] = "distinguishedName";
    attrs[5] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE,
            "(&(objectCategory=person)(objectClass=user)(badPwdCount>=1))",
            attrs, 0, NULL, NULL, NULL, 100, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("user badPwdCount search", rc,
                       "cannot enumerate accounts with failed logons");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[accounts with badPwdCount >= 1]\n");
    for (e = WLDAP32$ldap_first_entry(ld, res); e; e = WLDAP32$ldap_next_entry(ld, e)) {
        struct berval **n = WLDAP32$ldap_get_values_lenA(ld, e, "sAMAccountName");
        struct berval **b = WLDAP32$ldap_get_values_lenA(ld, e, "badPwdCount");
        struct berval **l = WLDAP32$ldap_get_values_lenA(ld, e, "lockoutTime");
        BeaconPrintf(CALLBACK_OUTPUT, "  %-32s bad=%.*s lockout=%.*s\n",
                     (n && n[0]) ? n[0]->bv_val : "(?)",
                     (b && b[0]) ? (int)b[0]->bv_len : 1,
                     (b && b[0]) ? b[0]->bv_val : "0",
                     (l && l[0]) ? (int)l[0]->bv_len : 1,
                     (l && l[0]) ? l[0]->bv_val : "0");
        if (n) WLDAP32$ldap_value_free_len(n);
        if (b) WLDAP32$ldap_value_free_len(b);
        if (l) WLDAP32$ldap_value_free_len(l);
        count++;
    }
    WLDAP32$ldap_msgfree(res);
    BeaconPrintf(CALLBACK_OUTPUT, "  returned: %d (limited to 100)\n", count);
}

void go(char *args, int alen)
{
    LDAP *ld;
    ULONG rc;
    char base[512];
    char *argbase = NULL;
    int blen = 0;
    (void)alen;

    if (args && alen > 0) {
        datap p;
        BeaconDataParse(&p, args, alen);
        argbase = BeaconDataExtract(&p, &blen);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ spray pre-check ================\n");

    ld = bof_ldap_open_ex(&rc);
    if (!ld) {
        bof_error_ldap("ldap_init/bind", rc,
                       "cannot reach or authenticate to a domain controller");
        return;
    }
    if (argbase && argbase[0]) {
        bof_strncpy(base, argbase, sizeof(base));
    } else if (bof_ldap_default_nc_ex(ld, base, sizeof(base), &rc) != 0) {
        bof_error_ldap("defaultNamingContext", rc,
                       "cannot read the domain naming context");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[lockout policy] %s\n", base);
    policy(ld, base);
    users(ld, base);

    WLDAP32$ldap_unbind(ld);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] threshold 0 means accounts never lock out; otherwise keep "
                 "attempts well below the threshold and observation window\n");
}
