/*
 * bof-oumap [base-dn]
 *
 * Dump the organizational-unit tree over LDAP with the policy-relevant
 * attributes:
 *   - distinguishedName, name, description
 *   - gPLink   (which GPOs are linked, and the link options)
 *   - gPOptions (1 = inheritance blocked)
 *   - whenCreated / whenChanged
 *
 * This is the quick way to see policy scope and blocked inheritance without
 * opening Group Policy Management.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

static void print_gplink(const char *link)
{
    const char *p = link;

    if (!link || !link[0]) return;
    while (p && *p) {
        const char *end = bof_strchr(p, ']');
        const char *semi;
        char item[512];
        int n;

        while (*p == '[') p++;
        if (!*p) break;
        if (!end) end = p + bof_strlen(p);
        n = (int)(end - p);
        if (n > (int)sizeof(item) - 1) n = sizeof(item) - 1;
        bof_memcpy(item, p, n);
        item[n] = 0;

        semi = bof_strchr(item, ';');
        if (semi) {
            char guid[256];
            int glen = (int)(semi - item);
            if (glen > (int)sizeof(guid) - 1) glen = sizeof(guid) - 1;
            bof_memcpy(guid, item, glen);
            guid[glen] = 0;
            /* Keep only the cn=... part. */
            {
                const char *cn = guid;
                const char *q = guid;
                while (*q) {
                    if ((q[0] == 'c' || q[0] == 'C') &&
                        (q[1] == 'n' || q[1] == 'N') && q[2] == '=') {
                        cn = q;
                        break;
                    }
                    q++;
                }
                BeaconPrintf(CALLBACK_OUTPUT, "      link %-52s options=%s\n",
                             cn, semi + 1);
            }
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "      link %s\n", item);
        }
        p = end;
        if (*p == ']') p++;
    }
}

void go(char *args, int alen)
{
    datap parser;
    char *basearg = "";
    int blen = 0, no = 0;
    LDAP *ld;
    LDAPMessage *res = NULL;
    ULONG rc, err = 0;
    char base[512] = "";
    PCHAR attrs[8];

    BeaconDataParse(&parser, args, alen);
    basearg = BeaconDataExtract(&parser, &blen);
    if (!basearg) basearg = "";

    ld = bof_ldap_open_ex(&err);
    if (!ld) {
        bof_error_ldap("ldap_init/bind", err,
                       "cannot reach or authenticate to a domain controller");
        return;
    }
    if (basearg[0])
        bof_strncpy(base, basearg, sizeof(base));
    else if (bof_ldap_default_nc_ex(ld, base, sizeof(base), &err) != 0) {
        bof_error_ldap("read defaultNamingContext", err,
                       "cannot determine the domain naming context");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    attrs[0] = "distinguishedName";
    attrs[1] = "name";
    attrs[2] = "description";
    attrs[3] = "gPLink";
    attrs[4] = "gPOptions";
    attrs[5] = "whenCreated";
    attrs[6] = "whenChanged";
    attrs[7] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE,
                                    "(objectClass=organizationalUnit)",
                                    attrs, 0, NULL, NULL, NULL, 0, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("ldap_search(organizationalUnit)", rc,
                       "the OU tree is not readable with this token");
        bof_error_context("base", base);
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ OU tree: %s ================\n", base);
    {
        LDAPMessage *e;
        for (e = WLDAP32$ldap_first_entry(ld, res); e;
             e = WLDAP32$ldap_next_entry(ld, e)) {
            char dn[1024] = "", name[256] = "", desc[512] = "";
            char link[1024] = "", created[64] = "", changed[64] = "";
            struct berval **vals;
            DWORD options = 0;

            bof_ldap_get_str(ld, e, "distinguishedName", dn, sizeof(dn));
            bof_ldap_get_str(ld, e, "name", name, sizeof(name));
            bof_ldap_get_str(ld, e, "description", desc, sizeof(desc));
            bof_ldap_get_str(ld, e, "whenCreated", created, sizeof(created));
            bof_ldap_get_str(ld, e, "whenChanged", changed, sizeof(changed));

            vals = WLDAP32$ldap_get_values_lenA(ld, e, "gPOptions");
            if (vals && vals[0]) {
                char tmp[32];
                int n = vals[0]->bv_len < 31 ? vals[0]->bv_len : 31;
                bof_memcpy(tmp, vals[0]->bv_val, n);
                tmp[n] = 0;
                options = (DWORD)bof_atoi(tmp);
            }
            if (vals) WLDAP32$ldap_value_free_len(vals);

            bof_ldap_get_str(ld, e, "gPLink", link, sizeof(link));

            BeaconPrintf(CALLBACK_OUTPUT, "\n[%s]\n",
                         dn[0] ? dn : (name[0] ? name : "?"));
            if (name[0] && bof_strcmp(name, dn) != 0)
                BeaconPrintf(CALLBACK_OUTPUT, "  name    : %s\n", name);
            if (desc[0])
                BeaconPrintf(CALLBACK_OUTPUT, "  desc    : %s\n", desc);
            BeaconPrintf(CALLBACK_OUTPUT, "  created : %s  changed: %s\n",
                         created[0] ? created : "-",
                         changed[0] ? changed : "-");
            BeaconPrintf(CALLBACK_OUTPUT, "  inherit : %s\n",
                         (options & 1) ? "BLOCKED (gPOptions=1)"
                                       : "enabled");
            print_gplink(link);
            no++;
        }
    }
    WLDAP32$ldap_msgfree(res);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d OU(s) under %s\n", no, base);
    WLDAP32$ldap_unbind(ld);
}
