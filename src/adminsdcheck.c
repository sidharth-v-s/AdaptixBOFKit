/*
 * bof-adminsdcheck
 *
 * AdminSDHolder persistence check.
 *
 * Objects with adminCount=1 are "protected": a background process on the PDC
 * copies the AdminSDHolder DACL onto them.  Comparing each protected
 * object's DACL with the live AdminSDHolder template exposes:
 *
 *   - ACEs added directly to a protected object (SDProp will remove them,
 *     but until then they are a backdoor)
 *   - objects whose DACL does not match the template (misconfiguration or a
 *     modified AdminSDHolder that has not propagated yet)
 *
 * Only non-inherited ACEs are compared, since inherited ACEs come from the
 * parent container and are expected to differ.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"
#include "adacl.h"

static int read_sd(LDAP *ld, const char *dn, bof_acl *acl)
{
    PCHAR attrs[2];
    LDAPMessage *res = NULL;
    ULONG rc;
    int ok = -1;

    attrs[0] = "nTSecurityDescriptor";
    attrs[1] = NULL;
    rc = WLDAP32$ldap_search_ext_sA(ld, dn, LDAP_SCOPE_BASE,
                                    "(objectClass=*)", attrs, 0,
                                    NULL, NULL, NULL, 1, &res);
    if (rc == LDAP_SUCCESS && res) {
        LDAPMessage *e = WLDAP32$ldap_first_entry(ld, res);
        if (e) {
            struct berval **v =
                WLDAP32$ldap_get_values_lenA(ld, e, "nTSecurityDescriptor");
            if (v && v[0] &&
                bof_acl_parse((const BYTE *)v[0]->bv_val,
                              v[0]->bv_len, acl) >= 0)
                ok = 0;
            if (v) WLDAP32$ldap_value_free_len(v);
        }
    }
    if (res) WLDAP32$ldap_msgfree(res);
    return ok;
}

static int same_ace(const bof_ace *a, const bof_ace *b)
{
    return a->mask == b->mask && a->type == b->type &&
           a->sidlen == b->sidlen &&
           bof_memcmp(a->sid, b->sid, a->sidlen) == 0;
}

static int list_has(const bof_acl *l, const bof_ace *a)
{
    int i;
    for (i = 0; i < l->n; i++)
        if (same_ace(&l->e[i], a)) return 1;
    return 0;
}

static void print_ace(const char *tag, const bof_ace *a)
{
    char name[256];
    bof_sid_to_name(a->sid, name, sizeof(name));
    BeaconPrintf(CALLBACK_OUTPUT,
                 "      %-8s %-34s %-8s mask=0x%08lx\n",
                 tag, name, bof_ace_type_name(a->type),
                 (unsigned long)a->mask);
}

static int diff_acl(const bof_acl *tmpl, const bof_acl *obj)
{
    int i, shown = 0, diff = 0;

    for (i = 0; i < obj->n; i++) {
        if (bof_ace_is_inherited(&obj->e[i])) continue;
        if (!list_has(tmpl, &obj->e[i])) {
            if (shown < 8) print_ace("added", &obj->e[i]);
            shown++;
            diff++;
        }
    }
    for (i = 0; i < tmpl->n; i++) {
        if (bof_ace_is_inherited(&tmpl->e[i])) continue;
        if (!list_has(obj, &tmpl->e[i])) {
            if (shown < 8) print_ace("missing", &tmpl->e[i]);
            shown++;
            diff++;
        }
    }
    if (diff > 8)
        BeaconPrintf(CALLBACK_OUTPUT, "      ... %d more difference(s)\n",
                     diff - 8);
    return diff;
}

void go(char *args, int alen)
{
    LDAP *ld;
    ULONG err = 0, rc;
    char base[512] = "", admdn[768] = "";
    LDAPMessage *res = NULL;
    PCHAR attrs[6];
    bof_acl template;
    unsigned long long tfp;
    int objects = 0, matches = 0, differs = 0;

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

    bof_snprintf(admdn, sizeof(admdn), "CN=AdminSDHolder,CN=System,%s", base);
    if (read_sd(ld, admdn, &template) != 0) {
        bof_error_text("AdminSDHolder", "cannot read the template DACL");
        bof_error_context("dn", admdn);
        WLDAP32$ldap_unbind(ld);
        return;
    }
    tfp = bof_acl_fingerprint(&template);

    attrs[0] = "distinguishedName";
    attrs[1] = "sAMAccountName";
    attrs[2] = "objectClass";
    attrs[3] = "nTSecurityDescriptor";
    attrs[4] = "adminCount";
    attrs[5] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE,
                                    "(adminCount=1)", attrs, 0,
                                    NULL, NULL, NULL, 0, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("ldap_search(adminCount=1)", rc,
                       "protected objects are not readable with this token");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ AdminSDHolder check ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] template: %s\n", admdn);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "    non-inherited ACEs=%d fingerprint=0x%016llx\n\n",
                 template.n, tfp);

    if (res) {
        LDAPMessage *e;
        for (e = WLDAP32$ldap_first_entry(ld, res); e;
             e = WLDAP32$ldap_next_entry(ld, e)) {
            char dn[1024] = "", sam[256] = "";
            struct berval **sdv;
            bof_acl acl;
            unsigned long long fp;
            int d;

            bof_ldap_get_str(ld, e, "distinguishedName", dn, sizeof(dn));
            bof_ldap_get_str(ld, e, "sAMAccountName", sam, sizeof(sam));
            sdv = WLDAP32$ldap_get_values_lenA(ld, e, "nTSecurityDescriptor");
            if (!sdv || !sdv[0]) {
                if (sdv) WLDAP32$ldap_value_free_len(sdv);
                BeaconPrintf(CALLBACK_OUTPUT, "[?] %s  <no SD readable>\n",
                             dn[0] ? dn : sam);
                objects++;
                continue;
            }
            if (bof_acl_parse((const BYTE *)sdv[0]->bv_val,
                              sdv[0]->bv_len, &acl) < 0) {
                WLDAP32$ldap_value_free_len(sdv);
                continue;
            }
            WLDAP32$ldap_value_free_len(sdv);

            fp = bof_acl_fingerprint(&acl);
            objects++;
            if (fp == tfp) {
                BeaconPrintf(CALLBACK_OUTPUT, "[=] %s\n",
                             dn[0] ? dn : (sam[0] ? sam : "?"));
                matches++;
                continue;
            }

            differs++;
            BeaconPrintf(CALLBACK_OUTPUT, "[!] %s  (DACL differs)\n",
                         dn[0] ? dn : (sam[0] ? sam : "?"));
            d = diff_acl(&template, &acl);
            if (!d)
                BeaconPrintf(CALLBACK_OUTPUT,
                             "      same ACEs in a different order/flag form "
                             "(fingerprint only)\n");
        }
        WLDAP32$ldap_msgfree(res);
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d protected object(s): %d match, %d differ\n",
                 objects, matches, differs);
    if (!objects)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] no adminCount=1 objects were returned\n");
    WLDAP32$ldap_unbind(ld);
}
