/*
 * bof-dclist [domain]
 *
 * Enumerate domain controllers without parsing LDAP blindly:
 *   - DsGetDcNameA with DS_FORCE_REDISCOVERY for the local (or given) domain
 *   - DsEnumerateDomainTrustsA, then DsGetDcNameA for every trusted domain
 *   - an LDAP query for all DC computer objects in the local domain
 *     (userAccountControl SERVER_TRUST_ACCOUNT 0x2000), which lists every
 *     DC rather than just the one DsGetDcName returns
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

#ifndef DS_FORCE_REDISCOVERY
#define DS_FORCE_REDISCOVERY 0x00000001
#endif

static void show_dc(const char *domain, DWORD extra_flags)
{
    PDOMAIN_CONTROLLER_INFOA dci = NULL;
    DWORD rc;

    rc = NETAPI32$DsGetDcNameA(NULL, domain, NULL, NULL,
                                DS_FORCE_REDISCOVERY | extra_flags, &dci);
    if (rc != ERROR_SUCCESS || !dci) {
        bof_error_win32("DsGetDcName", rc,
                        "no DC could be located for this domain");
        if (domain && domain[0]) bof_error_context("domain", domain);
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "  dc       : %s\n",
                 dci->DomainControllerName ? dci->DomainControllerName : "(?)");
    BeaconPrintf(CALLBACK_OUTPUT, "  address  : %s\n",
                 dci->DomainControllerAddress ? dci->DomainControllerAddress : "(?)");
    BeaconPrintf(CALLBACK_OUTPUT, "  domain   : %s\n",
                 dci->DomainName ? dci->DomainName : "(?)");
    BeaconPrintf(CALLBACK_OUTPUT, "  forest   : %s\n",
                 dci->DnsForestName ? dci->DnsForestName : "(?)");
    BeaconPrintf(CALLBACK_OUTPUT, "  dc site  : %s  client site: %s\n",
                 dci->DcSiteName ? dci->DcSiteName : "-",
                 dci->ClientSiteName ? dci->ClientSiteName : "-");
    BeaconPrintf(CALLBACK_OUTPUT, "  flags    : 0x%08lx\n",
                 (unsigned long)dci->Flags);
    NETAPI32$NetApiBufferFree(dci);
}

static void ldap_dcs(LDAP *ld, const char *base)
{
    PCHAR attrs[6];
    LDAPMessage *res = NULL;
    ULONG rc, count = 0;
    char filter[] =
        "(&(objectCategory=computer)"
        "(userAccountControl:1.2.840.113556.1.4.803:=8192))";

    attrs[0] = "dNSHostName";
    attrs[1] = "operatingSystem";
    attrs[2] = "operatingSystemVersion";
    attrs[3] = "whenCreated";
    attrs[4] = "serverReferenceBL";
    attrs[5] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE, filter,
                                    attrs, 0, NULL, NULL, NULL, 0, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("ldap_search(DC computers)", rc,
                       "the domain partition may not be readable with this token");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[LDAP DC computer objects]\n");
    {
        LDAPMessage *e;
        for (e = WLDAP32$ldap_first_entry(ld, res); e;
             e = WLDAP32$ldap_next_entry(ld, e)) {
            char host[512] = "", os[256] = "", ver[128] = "", created[64] = "";
            bof_ldap_get_str(ld, e, "dNSHostName", host, sizeof(host));
            bof_ldap_get_str(ld, e, "operatingSystem", os, sizeof(os));
            bof_ldap_get_str(ld, e, "operatingSystemVersion", ver, sizeof(ver));
            bof_ldap_get_str(ld, e, "whenCreated", created, sizeof(created));
            BeaconPrintf(CALLBACK_OUTPUT, "  %-40s  %s %s\n",
                         host[0] ? host : "(no dNSHostName)",
                         os[0] ? os : "-", ver[0] ? ver : "");
            if (created[0])
                BeaconPrintf(CALLBACK_OUTPUT, "      created %s\n", created);
            count++;
        }
    }
    WLDAP32$ldap_msgfree(res);
    BeaconPrintf(CALLBACK_OUTPUT, "  %lu DC object(s) (LDAP may cap results)\n",
                 (unsigned long)count);
}

void go(char *args, int alen)
{
    datap parser;
    char *domain = "";
    int dlen = 0;
    LDAP *ld = NULL;
    char base[512] = "";
    ULONG ldap_err = 0;
    PDS_DOMAIN_TRUSTSA trusts = NULL;
    ULONG count = 0, i;
    DWORD rc;

    BeaconDataParse(&parser, args, alen);
    domain = BeaconDataExtract(&parser, &dlen);
    if (!domain) domain = "";

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ domain controllers ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[DsGetDcName] %s\n",
                 domain[0] ? domain : "(local domain)");
    show_dc(domain[0] ? domain : NULL, 0);

    rc = NETAPI32$DsEnumerateDomainTrustsA(NULL, DS_DOMAIN_VALID_FLAGS,
                                           &trusts, &count);
    if (rc == ERROR_SUCCESS && trusts) {
        BeaconPrintf(CALLBACK_OUTPUT, "\n[trusted domains] %lu\n",
                     (unsigned long)count);
        for (i = 0; i < count; i++) {
            PDS_DOMAIN_TRUSTSA t = &trusts[i];
            const char *name = t->DnsDomainName ? t->DnsDomainName
                                                 : t->NetbiosDomainName;
            if (!name || !name[0]) continue;
            BeaconPrintf(CALLBACK_OUTPUT, "\n[%lu] %s\n",
                         (unsigned long)i + 1, name);
            show_dc(name, 0);
        }
        NETAPI32$NetApiBufferFree(trusts);
    } else if (rc != ERROR_SUCCESS) {
        bof_error_win32("DsEnumerateDomainTrusts", rc,
                        "trust enumeration failed; only the local DC is shown");
    }

    ld = bof_ldap_open_ex(&ldap_err);
    if (!ld) {
        bof_error_ldap("ldap_init/bind", ldap_err,
                       "LDAP DC enumeration skipped");
        return;
    }
    if (bof_ldap_default_nc_ex(ld, base, sizeof(base), &ldap_err) == 0)
        ldap_dcs(ld, base);
    else
        bof_error_ldap("read defaultNamingContext", ldap_err,
                       "cannot read the domain naming context");
    WLDAP32$ldap_unbind(ld);
}
