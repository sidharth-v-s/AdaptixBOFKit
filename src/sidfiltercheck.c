/*
 * bof-sidfiltercheck
 *
 * Enumerate AD trust links and report the trust attributes that control SID
 * filtering.  An external trust without TRUST_ATTRIBUTE_QUARANTINED_DOMAIN
 * accepts SIDs from the trusted domain, which is what makes SID-history and
 * forged-SID attacks interesting.
 *
 * Read-only LDAP against CN=System,<domain>.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

#define TRUST_NON_TRANSITIVE        0x00000001
#define TRUST_UPLEVEL_ONLY          0x00000002
#define TRUST_QUARANTINED_DOMAIN    0x00000004
#define TRUST_FOREST_TRANSITIVE     0x00000008
#define TRUST_CROSS_ORGANIZATION    0x00000010
#define TRUST_WITHIN_FOREST         0x00000020
#define TRUST_TREAT_AS_EXTERNAL     0x00000040
#define TRUST_TGT_DELEGATION        0x00000800

static void attr(LDAP *ld, LDAPMessage *e, const char *name, const char *label)
{
    struct berval **v = WLDAP32$ldap_get_values_lenA(ld, e, (PCHAR)name);
    if (v && v[0]) {
        BeaconPrintf(CALLBACK_OUTPUT, "    %-22s %.*s\n", label,
                     (int)v[0]->bv_len, v[0]->bv_val);
        WLDAP32$ldap_value_free_len(v);
    }
}

static DWORD attr_dword(LDAP *ld, LDAPMessage *e, const char *name, DWORD def)
{
    struct berval **v = WLDAP32$ldap_get_values_lenA(ld, e, (PCHAR)name);
    DWORD out = def;
    if (v && v[0] && v[0]->bv_val) {
        char b[64];
        int n = v[0]->bv_len < 63 ? (int)v[0]->bv_len : 63;
        bof_memcpy(b, v[0]->bv_val, (unsigned int)n);
        b[n] = 0;
        out = (DWORD)bof_atoi(b);
    }
    if (v) WLDAP32$ldap_value_free_len(v);
    return out;
}

void go(char *args, int alen)
{
    LDAP *ld;
    ULONG rc;
    char base[512], sys[768];
    LDAPMessage *res = NULL, *e;
    PCHAR attrs[8];
    int count = 0;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ trust SID filtering ================\n");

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
    bof_strncpy(sys, "CN=System,", sizeof(sys));
    bof_strncat(sys, base, sizeof(sys) - bof_strlen(sys) - 1);

    attrs[0] = "cn";
    attrs[1] = "trustPartner";
    attrs[2] = "trustDirection";
    attrs[3] = "trustAttributes";
    attrs[4] = "trustType";
    attrs[5] = "flatName";
    attrs[6] = "securityIdentifier";
    attrs[7] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, sys, LDAP_SCOPE_ONELEVEL,
                                    "(objectClass=trustedDomain)", attrs, 0,
                                    NULL, NULL, NULL, 100, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("trustedDomain search", rc,
                       "cannot enumerate trust objects");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    for (e = WLDAP32$ldap_first_entry(ld, res); e; e = WLDAP32$ldap_next_entry(ld, e)) {
        DWORD ta = attr_dword(ld, e, "trustAttributes", 0);
        DWORD dir = attr_dword(ld, e, "trustDirection", 0);

        BeaconPrintf(CALLBACK_OUTPUT, "\n  [trust]\n");
        attr(ld, e, "cn", "name");
        attr(ld, e, "trustPartner", "partner");
        attr(ld, e, "flatName", "flat name");
        attr(ld, e, "trustType", "type");
        BeaconPrintf(CALLBACK_OUTPUT, "    %-22s 0x%08lx (%s%s%s%s%s%s%s)\n",
                     "attributes", (unsigned long)ta,
                     (ta & TRUST_NON_TRANSITIVE) ? "non-transitive " : "",
                     (ta & TRUST_UPLEVEL_ONLY) ? "uplevel-only " : "",
                     (ta & TRUST_QUARANTINED_DOMAIN) ? "SID-filter " : "",
                     (ta & TRUST_FOREST_TRANSITIVE) ? "forest " : "",
                     (ta & TRUST_CROSS_ORGANIZATION) ? "cross-org " : "",
                     (ta & TRUST_WITHIN_FOREST) ? "within-forest " : "",
                     (ta & TRUST_TGT_DELEGATION) ? "tgt-delegation" : "");
        BeaconPrintf(CALLBACK_OUTPUT, "    %-22s %lu (%s)\n", "direction",
                     (unsigned long)dir,
                     dir == 1 ? "inbound" : dir == 2 ? "outbound" :
                     dir == 3 ? "bidirectional" : "disabled");

        if (ta & TRUST_WITHIN_FOREST)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [i] within-forest trust: SID filtering is normally off\n");
        else if (ta & TRUST_QUARANTINED_DOMAIN)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [+] SID filtering (quarantine) is enabled\n");
        else
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [!] external/forest trust without quarantine: "
                         "SIDs from the partner may be accepted\n");
        count++;
    }

    WLDAP32$ldap_msgfree(res);
    WLDAP32$ldap_unbind(ld);
    BeaconPrintf(CALLBACK_OUTPUT, "\nTrusts: %d\n", count);
}
