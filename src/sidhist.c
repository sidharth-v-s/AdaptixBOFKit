/*
 * bof-sidhist
 *
 * Find accounts carrying sIDHistory and show exactly what is inherited.
 * sIDHistory is a classic persistence / privilege-escalation path: an
 * account from another (possibly compromised) domain can keep its old SID,
 * including a Domain Admins RID, after migration.
 *
 * For each object the object's own objectSid domain and every sIDHistory
 * SID domain are compared.  Foreign-domain history and high-value RIDs
 * (500 Administrator, 512 Domain Admins, 518/519 Enterprise/Schema Admins)
 * are flagged.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"
#include "adacl.h"

static void sid_domain(const char *sid, char *out, int outsz)
{
    const char *last;
    int n;
    out[0] = 0;
    if (!sid || !sid[0]) return;
    last = sid + bof_strlen(sid);
    while (last > sid && *last != '-') last--;
    n = (int)(last - sid);
    if (n <= 0) return;
    if (n > outsz - 1) n = outsz - 1;
    bof_memcpy(out, sid, n);
    out[n] = 0;
}

static unsigned long sid_rid(const char *sid)
{
    const char *p = sid + bof_strlen(sid);
    while (p > sid && *p != '-') p--;
    if (*p == '-') p++;
    return (unsigned long)bof_atoi(p);
}

static const char *rid_note(unsigned long rid)
{
    switch (rid) {
    case 500: return "  [!] built-in Administrator RID";
    case 512: return "  [!] Domain Admins RID";
    case 516: return "  [!] Domain Controllers RID";
    case 518: return "  [!] Schema Admins RID";
    case 519: return "  [!] Enterprise Admins RID";
    case 520: return "  [!] Group Policy Creator Owners RID";
    }
    return "";
}

void go(char *args, int alen)
{
    LDAP *ld;
    ULONG err = 0, rc;
    char base[512] = "";
    LDAPMessage *res = NULL;
    PCHAR attrs[8];
    char filter[] = "(sIDHistory=*)";
    int objects = 0, history = 0, foreign = 0, highvalue = 0;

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

    attrs[0] = "sAMAccountName";
    attrs[1] = "distinguishedName";
    attrs[2] = "objectClass";
    attrs[3] = "objectSid";
    attrs[4] = "sIDHistory";
    attrs[5] = "userAccountControl";
    attrs[6] = "pwdLastSet";
    attrs[7] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE, filter,
                                    attrs, 0, NULL, NULL, NULL, 0, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("ldap_search(sIDHistory)", rc,
                       "sIDHistory is not readable with this token");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ sIDHistory audit ================\n");
    if (res) {
        LDAPMessage *e;
        for (e = WLDAP32$ldap_first_entry(ld, res); e;
             e = WLDAP32$ldap_next_entry(ld, e)) {
            char sam[256] = "", dn[1024] = "", pwd[64] = "", uac[64] = "";
            char own_sid[256] = "", own_dom[256] = "";
            struct berval **sv, **hv;
            ULONG nh, i;

            bof_ldap_get_str(ld, e, "sAMAccountName", sam, sizeof(sam));
            bof_ldap_get_str(ld, e, "distinguishedName", dn, sizeof(dn));
            bof_ldap_get_str(ld, e, "pwdLastSet", pwd, sizeof(pwd));
            bof_ldap_get_str(ld, e, "userAccountControl", uac, sizeof(uac));

            sv = WLDAP32$ldap_get_values_lenA(ld, e, "objectSid");
            if (sv && sv[0])
                bof_sid_to_str((const BYTE *)sv[0]->bv_val, own_sid,
                               sizeof(own_sid));
            if (sv) WLDAP32$ldap_value_free_len(sv);
            sid_domain(own_sid, own_dom, sizeof(own_dom));

            hv = WLDAP32$ldap_get_values_lenA(ld, e, "sIDHistory");
            if (!hv || !hv[0]) {
                if (hv) WLDAP32$ldap_value_free_len(hv);
                continue;
            }
            nh = WLDAP32$ldap_count_values_len(hv);
            if (nh > 32) nh = 32;

            BeaconPrintf(CALLBACK_OUTPUT, "\n[%s]\n",
                         sam[0] ? sam : "(no sAMAccountName)");
            if (dn[0]) BeaconPrintf(CALLBACK_OUTPUT, "    dn       : %s\n", dn);
            BeaconPrintf(CALLBACK_OUTPUT, "    objectSid: %s\n",
                         own_sid[0] ? own_sid : "-");
            if (uac[0]) BeaconPrintf(CALLBACK_OUTPUT,
                                     "    uac      : %s%s\n", uac,
                                     (bof_atoi(uac) & 0x0002) ? " [disabled]" : "");

            for (i = 0; i < nh; i++) {
                char hs[256] = "", hdom[256] = "", hname[256] = "";
                unsigned long rid;

                bof_sid_to_str((const BYTE *)hv[i]->bv_val, hs, sizeof(hs));
                if (!hs[0]) continue;
                sid_domain(hs, hdom, sizeof(hdom));
                rid = sid_rid(hs);
                if (hdom[0] && own_dom[0] &&
                    bof_stricmp(hdom, own_dom) != 0)
                    foreign++;
                if (rid_note(rid)[0]) highvalue++;

                {
                    char tmp[256];
                    bof_sid_to_name((const BYTE *)hv[i]->bv_val, tmp, sizeof(tmp));
                    bof_strncpy(hname, tmp, sizeof(hname));
                }
                BeaconPrintf(CALLBACK_OUTPUT,
                             "    history  : %s  %s%s%s\n",
                             hs,
                             hname[0] ? hname : "",
                             (hdom[0] && bof_stricmp(hdom, own_dom) != 0)
                                 ? "  [!] foreign domain" : "",
                             rid_note(rid));
                history++;
            }
            WLDAP32$ldap_value_free_len(hv);
            objects++;
        }
        WLDAP32$ldap_msgfree(res);
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d account(s), %d history SID(s), %d foreign, "
                 "%d high-value-RID\n",
                 objects, history, foreign, highvalue);
    if (!objects)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] no sIDHistory values found (common on non-migrated "
                     "forests)\n");
    WLDAP32$ldap_unbind(ld);
}
