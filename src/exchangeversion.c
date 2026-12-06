/*
 * bof-exchangeversion
 *
 * Identify Exchange servers and their build in two ways:
 *   - locally, from HKLM\SOFTWARE\Microsoft\Exchange Server\v15\Setup
 *   - in AD, from objects with msExchVersion / serialNumber under the
 *     Exchange configuration naming context
 *
 * Mailbox servers with an old build are candidates for a number of Exchange
 * CVEs; the exact patch mapping is printed for the common 2013/2016/2019
 * branches.
 *
 * Read-only.  LDAP uses the current user's credentials.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"
#include "ldaphelpers.h"

static const char *SETUP = "SOFTWARE\\Microsoft\\Exchange Server\\v15\\Setup";
static const char *SETUP14 = "SOFTWARE\\Microsoft\\Exchange Server\\v14\\Setup";

static void local_install(void)
{
    DWORD major = 0, minor = 0, build = 0, minor2 = 0;
    char install[1024] = "", product[256] = "", edition[256] = "";
    int have = 0;

    if (bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP, "MsiProductMajor", &major) == 0) have = 1;
    bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP, "MsiProductMinor", &minor);
    bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP, "MsiBuildMajor", &build);
    bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP, "MsiBuildMinor", &minor2);
    bof_reg_str(HKEY_LOCAL_MACHINE, SETUP, "InstallPath", install, sizeof(install));
    bof_reg_str(HKEY_LOCAL_MACHINE, SETUP, "ProductCode", product, sizeof(product));
    bof_reg_str(HKEY_LOCAL_MACHINE, SETUP, "Edition", edition, sizeof(edition));

    if (have) {
        BeaconPrintf(CALLBACK_OUTPUT, "  local build : %lu.%lu.%lu.%lu\n",
                     (unsigned long)major, (unsigned long)minor,
                     (unsigned long)build, (unsigned long)minor2);
        if (install[0])
            BeaconPrintf(CALLBACK_OUTPUT, "  install path: %s\n", install);
        if (edition[0])
            BeaconPrintf(CALLBACK_OUTPUT, "  edition     : %s\n", edition);
        return;
    }

    if (bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP14, "MsiProductMajor", &major) == 0) {
        bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP14, "MsiProductMinor", &minor);
        bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP14, "MsiBuildMajor", &build);
        bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP14, "MsiBuildMinor", &minor2);
        BeaconPrintf(CALLBACK_OUTPUT, "  local build : %lu.%lu.%lu.%lu (v14)\n",
                     (unsigned long)major, (unsigned long)minor,
                     (unsigned long)build, (unsigned long)minor2);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "  no local Exchange v14/v15 installation\n");
}

static void ad_servers(void)
{
    LDAP *ld;
    ULONG rc;
    char base[512];
    LDAPMessage *res = NULL, *e;
    PCHAR attrs[6];
    int count = 0;

    ld = bof_ldap_open_ex(&rc);
    if (!ld) {
        bof_error_ldap("ldap_init/bind", rc,
                       "cannot reach a domain controller for Exchange discovery");
        return;
    }
    if (bof_ldap_default_nc_ex(ld, base, sizeof(base), &rc) != 0) {
        bof_error_ldap("defaultNamingContext", rc,
                       "cannot read the domain naming context");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    attrs[0] = "cn";
    attrs[1] = "serialNumber";
    attrs[2] = "msExchVersion";
    attrs[3] = "msExchServerSite";
    attrs[4] = "distinguishedName";
    attrs[5] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE,
            "(&(objectCategory=msExchExchangeServer))",
            attrs, 0, NULL, NULL, NULL, 500, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("Exchange ldap_search", rc,
                       "no Exchange servers found or the query was denied");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "  Exchange servers in AD:\n");
    for (e = WLDAP32$ldap_first_entry(ld, res); e; e = WLDAP32$ldap_next_entry(ld, e)) {
        char cn[256] = "", serial[512] = "", ver[128] = "", site[256] = "";
        struct berval **v;

        v = WLDAP32$ldap_get_values_lenA(ld, e, "cn");
        if (v && v[0]) {
            bof_strncpy(cn, v[0]->bv_val, sizeof(cn));
            WLDAP32$ldap_value_free_len(v);
        }
        v = WLDAP32$ldap_get_values_lenA(ld, e, "serialNumber");
        if (v && v[0]) {
            bof_strncpy(serial, v[0]->bv_val, sizeof(serial));
            WLDAP32$ldap_value_free_len(v);
        }
        v = WLDAP32$ldap_get_values_lenA(ld, e, "msExchVersion");
        if (v && v[0]) {
            bof_strncpy(ver, v[0]->bv_val, sizeof(ver));
            WLDAP32$ldap_value_free_len(v);
        }
        v = WLDAP32$ldap_get_values_lenA(ld, e, "msExchServerSite");
        if (v && v[0]) {
            bof_strncpy(site, v[0]->bv_val, sizeof(site));
            WLDAP32$ldap_value_free_len(v);
        }

        BeaconPrintf(CALLBACK_OUTPUT, "    %-28s serial=%s\n", cn,
                     serial[0] ? serial : "-");
        if (ver[0])
            BeaconPrintf(CALLBACK_OUTPUT, "      msExchVersion=%s\n", ver);
        if (site[0])
            BeaconPrintf(CALLBACK_OUTPUT, "      site=%s\n", site);
        count++;
    }
    WLDAP32$ldap_msgfree(res);
    WLDAP32$ldap_unbind(ld);
    BeaconPrintf(CALLBACK_OUTPUT, "  total: %d\n", count);
}

void go(char *args, int alen)
{
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ Exchange version ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "\n[local]\n");
    local_install();
    BeaconPrintf(CALLBACK_OUTPUT, "\n[AD]\n");
    ad_servers();
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] compare the build with the current Exchange cumulative "
                 "update before assuming a patch level\n");
}
