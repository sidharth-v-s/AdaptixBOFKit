/*
 * bof-gpolinkcheck
 *
 * Enumerate Group Policy links in the domain and at the site level.  Each
 * link's gPLink value is parsed so the output shows the link order and the
 * per-link flags: enabled, disabled and enforced (no override).
 *
 * Read-only LDAP.  Useful for spotting a GPO that is enforced high in the
 * tree, or an OU link that is disabled and therefore not doing what an
 * operator expects.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

static void print_link(const char *link)
{
    const char *p = link;
    int order = 1;

    while (p && *p) {
        char entry[1200];
        char *semi;
        int n = 0;

        while (*p == '[') p++;
        if (!*p) break;
        semi = (char *)p;
        while (*semi && *semi != ';' && *semi != ']') semi++;
        n = (int)(semi - p);
        if (n <= 0 || n >= (int)sizeof(entry)) break;
        bof_memcpy(entry, p, (unsigned int)n);
        entry[n] = 0;

        if (*semi == ';') {
            DWORD flags = (DWORD)bof_atoi(semi + 1);
            const char *dn = entry;
            if (bof_strncmp(dn, "LDAP://", 7) == 0) dn += 7;
            BeaconPrintf(CALLBACK_OUTPUT,
                         "      %2d. %-70s %s%s%s\n", order++, dn,
                         (flags & 1) ? "DISABLED " : "enabled ",
                         (flags & 2) ? "ENFORCED " : "",
                         (flags & 4) ? "NO-OVERRIDE" : "");
        }
        while (*semi && *semi != ']') semi++;
        p = (*semi == ']') ? semi + 1 : semi;
    }
}

static void search_links(LDAP *ld, const char *base, const char *scope_filter,
                         const char *label)
{
    LDAPMessage *res = NULL, *e;
    PCHAR attrs[6];
    ULONG rc;
    int count = 0;

    attrs[0] = "distinguishedName";
    attrs[1] = "gPLink";
    attrs[2] = "gPCFileSysPath";
    attrs[3] = "displayName";
    attrs[4] = "name";
    attrs[5] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE,
                                    scope_filter, attrs, 0, NULL, NULL,
                                    NULL, 200, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap(label, rc, "cannot enumerate linked policy containers");
        return;
    }

    for (e = WLDAP32$ldap_first_entry(ld, res); e; e = WLDAP32$ldap_next_entry(ld, e)) {
        struct berval **dn = WLDAP32$ldap_get_values_lenA(ld, e, "distinguishedName");
        struct berval **link = WLDAP32$ldap_get_values_lenA(ld, e, "gPLink");

        if (dn && dn[0] && link && link[0]) {
            BeaconPrintf(CALLBACK_OUTPUT, "\n  [container] %s\n", dn[0]->bv_val);
            print_link(link[0]->bv_val);
            count++;
        }
        if (dn) WLDAP32$ldap_value_free_len(dn);
        if (link) WLDAP32$ldap_value_free_len(link);
    }
    WLDAP32$ldap_msgfree(res);
    BeaconPrintf(CALLBACK_OUTPUT, "  linked containers: %d\n", count);
}

void go(char *args, int alen)
{
    LDAP *ld;
    ULONG rc;
    char base[512], config[512], sites[768];

    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ Group Policy links ================\n");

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

    BeaconPrintf(CALLBACK_OUTPUT, "\n[domain / OU links]\n");
    search_links(ld, base, "(gPLink=*)", "gPLink search");

    if (bof_ldap_config_nc_ex(ld, config, sizeof(config), &rc) == 0) {
        bof_strncpy(sites, "CN=Sites,", sizeof(sites));
        bof_strncat(sites, config, sizeof(sites) - bof_strlen(sites) - 1);
        BeaconPrintf(CALLBACK_OUTPUT, "\n[site links] %s\n", sites);
        search_links(ld, sites, "(objectClass=site)", "site gPLink search");
    }

    WLDAP32$ldap_unbind(ld);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] flags: 1=link disabled, 2=enforced, 4=no override\n");
}
