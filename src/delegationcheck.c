/*
 * bof-delegationcheck [search-base] [max]
 *
 * One-pass enumeration of Kerberos delegation configuration in the domain:
 *
 *   unconstrained       userAccountControl TRUSTED_FOR_DELEGATION (0x80000)
 *   protocol transition TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000)
 *   constrained         msDS-AllowedToDelegateTo
 *   resource-based      msDS-AllowedToActOnBehalfOfOtherIdentity
 *
 * The search is a single LDAP query against the domain naming context using
 * the bitwise userAccountControl matching rule.  Results are review
 * candidates: confirm the trustee's group membership and rights before
 * attempting abuse.  No directory data is modified.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

#define UAC_TRUSTED_FOR_DELEGATION       0x00080000UL
#define UAC_TRUSTED_TO_AUTH_FOR_DELEGATION 0x01000000UL

static DWORD uac_value(LDAP *ld, LDAPMessage *e)
{
    char buf[32];
    if (bof_ldap_get_str(ld, e, "userAccountControl", buf, sizeof(buf)) != 0)
        return 0;
    return (DWORD)bof_atoi(buf);
}

static void print_delegation_targets(LDAP *ld, LDAPMessage *e)
{
    struct berval **vals =
        WLDAP32$ldap_get_values_lenA(ld, e, "msDS-AllowedToDelegateTo");
    ULONG n, i;

    if (!vals) return;
    n = WLDAP32$ldap_count_values_len(vals);
    BeaconPrintf(CALLBACK_OUTPUT, "    allowedToDelegateTo (%lu):\n",
                 (unsigned long)n);
    for (i = 0; i < n && i < 64; i++) {
        BeaconPrintf(CALLBACK_OUTPUT, "      ");
        bof_ldap_print_value(vals[i]);
        BeaconPrintf(CALLBACK_OUTPUT, "\n");
    }
    if (n > 64)
        BeaconPrintf(CALLBACK_OUTPUT, "      ... %lu more\n",
                     (unsigned long)(n - 64));
    WLDAP32$ldap_value_free_len(vals);
}

static void enum_delegation(LDAP *ld, const char *base, int max)
{
    static const char *filter =
        "(&(|(objectClass=user)(objectClass=computer))"
        "(|(userAccountControl:1.2.840.113556.1.4.803:=524288)"
        "(userAccountControl:1.2.840.113556.1.4.803:=16777216)"
        "(msDS-AllowedToDelegateTo=*)"
        "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)))";
    PCHAR attrs[8];
    LDAPMessage *res = NULL;
    LDAPMessage *e;
    ULONG rc;
    int total = 0, unconstrained = 0, constrained = 0, rbcd = 0, trans = 0;

    attrs[0] = "distinguishedName";
    attrs[1] = "sAMAccountName";
    attrs[2] = "userAccountControl";
    attrs[3] = "msDS-AllowedToDelegateTo";
    attrs[4] = "msDS-AllowedToActOnBehalfOfOtherIdentity";
    attrs[5] = "objectClass";
    attrs[6] = NULL;
    attrs[7] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE, (PCHAR)filter,
                                    attrs, 0, NULL, NULL, NULL, 1000, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("delegation ldap_search", rc,
                       "cannot enumerate delegation objects");
        bof_error_context("base", base);
        return;
    }

    for (e = WLDAP32$ldap_first_entry(ld, res); e;
         e = WLDAP32$ldap_next_entry(ld, e)) {
        char sam[256], dn[1024];
        DWORD uac;
        int is_unconstrained, is_trans, has_constrained, has_rbcd;
        struct berval **vals;

        if (bof_ldap_get_str(ld, e, "sAMAccountName", sam, sizeof(sam)) != 0)
            bof_strcpy(sam, "?");
        if (bof_ldap_get_str(ld, e, "distinguishedName", dn, sizeof(dn)) != 0)
            dn[0] = 0;

        uac = uac_value(ld, e);
        is_unconstrained = (uac & UAC_TRUSTED_FOR_DELEGATION) != 0;
        is_trans = (uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION) != 0;

        vals = WLDAP32$ldap_get_values_lenA(ld, e, "msDS-AllowedToDelegateTo");
        has_constrained = vals && WLDAP32$ldap_count_values_len(vals) > 0;
        if (vals) WLDAP32$ldap_value_free_len(vals);

        vals = WLDAP32$ldap_get_values_lenA(ld, e,
                     "msDS-AllowedToActOnBehalfOfOtherIdentity");
        has_rbcd = vals && WLDAP32$ldap_count_values_len(vals) > 0;
        if (vals) WLDAP32$ldap_value_free_len(vals);

        if (!is_unconstrained && !is_trans && !has_constrained && !has_rbcd)
            continue;
        if (total >= max) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "[*] result limit %d reached; narrow the search base\n",
                         max);
            break;
        }

        total++;
        if (is_unconstrained) unconstrained++;
        if (is_trans) trans++;
        if (has_constrained) constrained++;
        if (has_rbcd) rbcd++;

        BeaconPrintf(CALLBACK_OUTPUT, "\n%s\n", sam);
        BeaconPrintf(CALLBACK_OUTPUT, "    dn : %s\n", dn);
        BeaconPrintf(CALLBACK_OUTPUT, "    uac: 0x%08lx\n", (unsigned long)uac);
        if (is_unconstrained)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [UNCONSTRAINED] TRUSTED_FOR_DELEGATION\n");
        if (is_trans)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [PROTOCOL TRANSITION] TRUSTED_TO_AUTH_FOR_DELEGATION\n");
        if (has_constrained) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [CONSTRAINED] msDS-AllowedToDelegateTo set\n");
            print_delegation_targets(ld, e);
        }
        if (has_rbcd)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [RESOURCE-BASED] msDS-AllowedToActOnBehalfOfOtherIdentity set\n");
    }

    WLDAP32$ldap_msgfree(res);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d object(s): %d unconstrained, %d protocol-transition, "
                 "%d constrained, %d resource-based\n",
                 total, unconstrained, trans, constrained, rbcd);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] unconstrained hosts can capture TGTs; constrained/RBCD "
                 "targets need a service ticket request\n");
}

void go(char *args, int alen)
{
    datap parser;
    char *want_base = "", *mp = "";
    int blen = 0, mlen = 0, max = 200;
    char base[1024];
    LDAP *ld;
    ULONG rc;

    BeaconDataParse(&parser, args, alen);
    want_base = BeaconDataExtract(&parser, &blen);
    mp = BeaconDataExtract(&parser, &mlen);
    if (mp && mp[0]) max = bof_atoi(mp);
    if (max <= 0 || max > 2000) max = 200;
    if (!want_base) want_base = "";

    ld = bof_ldap_open_ex(&rc);
    if (!ld) {
        bof_error_ldap("ldap_init/bind", rc,
                       "cannot reach or authenticate to a domain controller");
        return;
    }
    if (want_base[0]) {
        bof_strncpy(base, want_base, sizeof(base));
    } else if (bof_ldap_default_nc_ex(ld, base, sizeof(base), &rc) != 0) {
        bof_error_ldap("rootDSE defaultNamingContext", rc,
                       "cannot read the domain naming context");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ Kerberos delegation ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] base: %s\n", base);
    enum_delegation(ld, base, max);

    WLDAP32$ldap_unbind(ld);
}
