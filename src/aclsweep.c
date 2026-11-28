/*
 * bof-aclsweep <principal> [filter] [max]
 *
 * Find every AD object where a principal holds dangerous rights:
 * GenericAll, GenericWrite, WriteDACL or WriteOwner.
 *
 * The principal is resolved to an objectSid over LDAP (works for domain users
 * and groups), then every object's nTSecurityDescriptor is parsed locally and
 * matching ACEs are reported.  Inherited ACEs are marked.  This is the inline
 * equivalent of the interesting half of a BloodHound ACL query.
 *
 * filter defaults to (objectClass=*) and max to 2000; AD may still cap the
 * result set at its MaxPageSize.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"
#include "adacl.h"
#include "adsd.h"

#define RIGHTS_GENERIC_ALL   0x10000000U
#define RIGHTS_GENERIC_WRITE 0x40000000U
#define RIGHTS_WRITE_DACL    0x00040000U
#define RIGHTS_WRITE_OWNER   0x00080000U

static int resolve_principal(LDAP *ld, const char *base, const char *principal,
                             BYTE *sid, DWORD *sidlen,
                             char *pdn, int pdnsz, ULONG *err)
{
    char esc[512], filter[1024];
    PCHAR attrs[3];
    LDAPMessage *res = NULL;
    ULONG rc;
    int ok = -1;

    *sidlen = 0;
    if (err) *err = LDAP_SUCCESS;
    bof_ldap_escape(principal, esc, sizeof(esc));
    bof_snprintf(filter, sizeof(filter),
                 "(&(|(sAMAccountName=%s)(userPrincipalName=%s))"
                 "(|(objectClass=user)(objectClass=group)(objectClass=computer)))",
                 esc, esc);
    attrs[0] = "objectSid";
    attrs[1] = "distinguishedName";
    attrs[2] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE, filter,
                                    attrs, 0, NULL, NULL, NULL, 1, &res);
    if (rc == LDAP_SUCCESS && res) {
        LDAPMessage *e = WLDAP32$ldap_first_entry(ld, res);
        if (e) {
            struct berval **vals = WLDAP32$ldap_get_values_lenA(ld, e, "objectSid");
            if (vals && vals[0] && vals[0]->bv_len <= 68) {
                bof_memcpy(sid, vals[0]->bv_val, vals[0]->bv_len);
                *sidlen = vals[0]->bv_len;
                ok = 0;
            }
            if (vals) WLDAP32$ldap_value_free_len(vals);
            bof_ldap_get_str(ld, e, "distinguishedName", pdn, pdnsz);
            if (ok != 0) {
                /* The object exists but the SID was not readable; derive it
                 * from the objectSid string is not possible, so report why. */
                if (err) *err = LDAP_NO_SUCH_ATTRIBUTE;
            }
        } else if (err) {
            *err = LDAP_NO_RESULTS_RETURNED;
        }
    } else if (err) {
        *err = rc;
    }
    if (res) WLDAP32$ldap_msgfree(res);
    return ok;
}

static void rights_str(DWORD mask, char *out, int outsz)
{
    int first = 1;
    out[0] = 0;
#define ADD(name) do { \
        if (!first) bof_strncat(out, "|", outsz - bof_strlen(out) - 1); \
        bof_strncat(out, name, outsz - bof_strlen(out) - 1); \
        first = 0; \
    } while (0)
    if (mask & RIGHTS_GENERIC_ALL)   ADD("GenericAll");
    if (mask & RIGHTS_GENERIC_WRITE) ADD("GenericWrite");
    if (mask & RIGHTS_WRITE_DACL)    ADD("WriteDACL");
    if (mask & RIGHTS_WRITE_OWNER)   ADD("WriteOwner");
#undef ADD
    if (first) bof_strncpy(out, "-", outsz);
}

void go(char *args, int alen)
{
    datap parser;
    char *principal = "", *filter = "";
    int plen = 0, flen = 0, max = 2000;
    LDAP *ld;
    ULONG err = 0, rc;
    char base[512] = "", pdn[1024] = "";
    BYTE sid[68];
    DWORD sidlen = 0;
    LDAPMessage *res = NULL;
    PCHAR attrs[4];
    int scanned = 0, hits = 0;

    BeaconDataParse(&parser, args, alen);
    principal = BeaconDataExtract(&parser, &plen);
    filter = BeaconDataExtract(&parser, &flen);
    max = BeaconDataInt(&parser);
    if (!principal || !principal[0]) {
        BeaconPrintf(CALLBACK_ERROR,
                     "usage: aclsweep <principal> [filter] [max-objects]\n");
        return;
    }
    if (!filter || !filter[0]) filter = "(objectClass=*)";
    if (max <= 0 || max > 20000) max = 2000;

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

    if (resolve_principal(ld, base, principal, sid, &sidlen,
                          pdn, sizeof(pdn), &err) != 0) {
        bof_error_ldap("resolve principal", err,
                       "no user/group/computer matched that name");
        bof_error_context("principal", principal);
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ ACL sweep ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] principal: %s\n", principal);
    if (pdn[0]) BeaconPrintf(CALLBACK_OUTPUT, "    dn       : %s\n", pdn);
    {
        char sidstr[128], sidname[256];
        bof_sid_to_str(sid, sidstr, sizeof(sidstr));
        bof_sid_to_name(sid, sidname, sizeof(sidname));
        BeaconPrintf(CALLBACK_OUTPUT, "    sid      : %s (%s)\n",
                     sidstr[0] ? sidstr : "?", sidname);
    }
    BeaconPrintf(CALLBACK_OUTPUT, "    filter   : %s\n\n", filter);

    attrs[0] = "distinguishedName";
    attrs[1] = "nTSecurityDescriptor";
    attrs[2] = "sAMAccountName";
    attrs[3] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE, filter,
                                    attrs, 0, NULL, NULL, NULL,
                                    (ULONG)max, &res);
    if (rc != LDAP_SUCCESS && rc != LDAP_SIZELIMIT_EXCEEDED) {
        bof_error_ldap("ldap_search(ACL sweep)", rc,
                       "the directory could not be searched");
        bof_error_context("base", base);
        WLDAP32$ldap_unbind(ld);
        return;
    }
    if (rc == LDAP_SIZELIMIT_EXCEEDED)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] server size limit reached at %d object(s)\n\n", max);

    if (res) {
        LDAPMessage *e;
        for (e = WLDAP32$ldap_first_entry(ld, res); e;
             e = WLDAP32$ldap_next_entry(ld, e)) {
            char dn[1024] = "", sam[256] = "";
            struct berval **sdvals;
            bof_acl acl;
            int i, matched = 0;

            scanned++;
            sdvals = WLDAP32$ldap_get_values_lenA(ld, e, "nTSecurityDescriptor");
            if (!sdvals || !sdvals[0]) {
                if (sdvals) WLDAP32$ldap_value_free_len(sdvals);
                continue;
            }
            if (bof_acl_parse((const BYTE *)sdvals[0]->bv_val,
                              sdvals[0]->bv_len, &acl) <= 0) {
                WLDAP32$ldap_value_free_len(sdvals);
                continue;
            }
            WLDAP32$ldap_value_free_len(sdvals);

            for (i = 0; i < acl.n; i++) {
                bof_ace *a = &acl.e[i];
                char rights[128];
                if (!bof_ace_is_allow(a)) continue;
                if (!bof_ace_sid_eq(a, sid, sidlen)) continue;
                rights_str(a->mask, rights, sizeof(rights));
                if (bof_strcmp(rights, "-") == 0) continue;

                if (!matched) {
                    bof_ldap_get_str(ld, e, "distinguishedName", dn, sizeof(dn));
                    bof_ldap_get_str(ld, e, "sAMAccountName", sam, sizeof(sam));
                    BeaconPrintf(CALLBACK_OUTPUT, "[+] %s\n",
                                 dn[0] ? dn : (sam[0] ? sam : "?"));
                    matched = 1;
                    hits++;
                }
                BeaconPrintf(CALLBACK_OUTPUT,
                             "    %-8s %-32s mask=0x%08lx%s\n",
                             bof_ace_type_name(a->type), rights,
                             (unsigned long)a->mask,
                             bof_ace_is_inherited(a) ? "  [inherited]" : "");
            }
        }
        WLDAP32$ldap_msgfree(res);
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d object(s) scanned, %d with matching rights\n",
                 scanned, hits);
    if (!hits)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] no GenericAll/GenericWrite/WriteDACL/WriteOwner ACE "
                     "for this principal in the result set\n");
    WLDAP32$ldap_unbind(ld);
}
