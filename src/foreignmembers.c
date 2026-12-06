/*
 * bof-foreignmembers
 *
 * Enumerate Foreign Security Principals (FSPs) in the domain and the groups
 * they belong to.  FSP objects are placeholders for SIDs from trusted
 * domains, so they are the quickest way to see where a trusted domain's
 * principals have been granted access.
 *
 * Read-only LDAP.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

static void sid_string(struct berval *bv, char *out, int outsz)
{
    PSID sid = NULL;
    out[0] = 0;
    if (!bv || !bv->bv_val || bv->bv_len < 8) return;
    sid = (PSID)bv->bv_val;
    if (!ADVAPI32$IsValidSid(sid)) return;
    {
        LPSTR s = NULL;
        if (ADVAPI32$ConvertSidToStringSidA(sid, &s) && s) {
            bof_strncpy(out, s, outsz);
            KERNEL32$LocalFree(s);
        }
    }
}

void go(char *args, int alen)
{
    LDAP *ld;
    ULONG rc;
    char base[512];
    LDAPMessage *res = NULL, *e;
    PCHAR attrs[6];
    int count = 0;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ foreign security principals ================\n");

    ld = bof_ldap_open_ex(&rc);
    if (!ld) {
        bof_error_ldap("ldap_init/bind", rc,
                       "cannot reach or authenticate to a domain controller");
        return;
    }
    if (bof_ldap_default_nc_ex(ld, base, sizeof(base), &rc) != 0) {
        bof_error_ldap("defaultNamingContext", rc,
                       "cannot read the domain naming context");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    attrs[0] = "cn";
    attrs[1] = "objectSid";
    attrs[2] = "memberOf";
    attrs[3] = "distinguishedName";
    attrs[4] = "objectClass";
    attrs[5] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE,
            "(objectClass=foreignSecurityPrincipal)", attrs, 0, NULL, NULL,
            NULL, 500, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("FSP search", rc,
                       "cannot enumerate foreign security principals");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    for (e = WLDAP32$ldap_first_entry(ld, res); e; e = WLDAP32$ldap_next_entry(ld, e)) {
        struct berval **cn = WLDAP32$ldap_get_values_lenA(ld, e, "cn");
        struct berval **sid = WLDAP32$ldap_get_values_lenA(ld, e, "objectSid");
        struct berval **mo = WLDAP32$ldap_get_values_lenA(ld, e, "memberOf");
        char s[256], cnbuf[512];

        bof_strncpy(cnbuf, (cn && cn[0]) ? cn[0]->bv_val : "(unnamed)", sizeof(cnbuf));
        sid_string((sid && sid[0]) ? sid[0] : NULL, s, sizeof(s));

        BeaconPrintf(CALLBACK_OUTPUT, "  %-44s %s\n", cnbuf,
                     s[0] ? s : "(bad SID)");
        if (mo && mo[0]) {
            ULONG i;
            for (i = 0; mo[i]; i++)
                BeaconPrintf(CALLBACK_OUTPUT, "      memberOf: %s\n", mo[i]->bv_val);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "      memberOf: (none)\n");
        }
        if (cn) WLDAP32$ldap_value_free_len(cn);
        if (sid) WLDAP32$ldap_value_free_len(sid);
        if (mo) WLDAP32$ldap_value_free_len(mo);
        count++;
    }

    WLDAP32$ldap_msgfree(res);
    WLDAP32$ldap_unbind(ld);
    BeaconPrintf(CALLBACK_OUTPUT, "\nForeign principals: %d\n", count);
}
