/*
 * bof-msadmcs
 *
 * Surface two often-missed AD attribute families:
 *
 *   msDFSR-*   Distributed File System Replication configuration
 *              (replication group GUID, content-set GUID, DFS path, filters,
 *              enabled/RDC/compression flags)
 *   msSFU30*   Services for UNIX / NIS mappings
 *              (NIS name/domain, uid/gid number, home, shell, map name)
 *
 * Both are readable by normal domain users in most forests.  DFSR metadata
 * identifies replication partners and paths that can be abused for lateral
 * movement; NIS mappings leak Unix identity and password-hash presence
 * (the hash itself is never printed).
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"

static const char *attr_list[] = {
    "msDFSR-ReplicationGroupGuid",
    "msDFSR-ContentSetGuid",
    "msDFSR-DfsPath",
    "msDFSR-RootPath",
    "msDFSR-DirectoryFilter",
    "msDFSR-FileFilter",
    "msDFSR-Enabled",
    "msDFSR-RdcEnabled",
    "msDFSR-CompressionEnabled",
    "msDFSR-Options",
    "msDFSR-Version",
    "msDFSR-DfsLinkTarget",
    "msSFU30Name",
    "msSFU30NisDomain",
    "msSFU30UidNumber",
    "msSFU30GidNumber",
    "msSFU30HomeDirectory",
    "msSFU30LoginShell",
    "msSFU30MapName",
    "msSFU30Password",
    NULL
};

static void print_values(LDAP *ld, LDAPMessage *e, const char *attr)
{
    struct berval **vals = WLDAP32$ldap_get_values_lenA(ld, e, (PCHAR)attr);
    ULONG n, i;

    if (!vals || !vals[0]) {
        if (vals) WLDAP32$ldap_value_free_len(vals);
        return;
    }
    n = WLDAP32$ldap_count_values_len(vals);
    if (n > 16) n = 16;

    for (i = 0; i < n; i++) {
        struct berval *bv = vals[i];
        int printable = 1;
        ULONG k;

        if (bof_stricmp(attr, "msSFU30Password") == 0) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    %-28s : present (value redacted)\n", attr);
            break;
        }
        if (!bv || !bv->bv_val) continue;
        for (k = 0; k < bv->bv_len; k++) {
            unsigned char c = (unsigned char)bv->bv_val[k];
            if (c < 0x20 && c != '\t') { printable = 0; break; }
        }
        if (printable) {
            char tmp[1024];
            ULONG len = bv->bv_len < sizeof(tmp) - 1
                            ? bv->bv_len : sizeof(tmp) - 1;
            bof_memcpy(tmp, bv->bv_val, len);
            tmp[len] = 0;
            BeaconPrintf(CALLBACK_OUTPUT, "    %-28s : %s\n", attr, tmp);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "    %-28s : <binary %lu byte(s)>\n",
                         attr, (unsigned long)bv->bv_len);
        }
    }
    WLDAP32$ldap_value_free_len(vals);
}

void go(char *args, int alen)
{
    LDAP *ld;
    ULONG err = 0, rc;
    char base[512] = "";
    LDAPMessage *res = NULL;
    PCHAR attrs[24];
    int i, count = 0;
    char filter[] =
        "(|(msDFSR-ContentSetGuid=*)(msDFSR-DfsPath=*)"
        "(msDFSR-ReplicationGroupGuid=*)(msDFSR-RootPath=*)"
        "(msSFU30Name=*)(msSFU30NisDomain=*)"
        "(msSFU30UidNumber=*)(msSFU30GidNumber=*))";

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

    attrs[0] = "distinguishedName";
    for (i = 0; attr_list[i] && i < 22; i++)
        attrs[i + 1] = (PCHAR)attr_list[i];
    attrs[i + 1] = NULL;

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE, filter,
                                    attrs, 0, NULL, NULL, NULL, 0, &res);
    if (rc != LDAP_SUCCESS) {
        bof_error_ldap("ldap_search(msDFSR/msSFU30)", rc,
                       "these attributes may not be readable in this forest");
        bof_error_context("base", base);
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ DFSR / SFU attributes ================\n");
    if (res) {
        LDAPMessage *e;
        for (e = WLDAP32$ldap_first_entry(ld, res); e;
             e = WLDAP32$ldap_next_entry(ld, e)) {
            char dn[1024] = "";
            bof_ldap_get_str(ld, e, "distinguishedName", dn, sizeof(dn));
            BeaconPrintf(CALLBACK_OUTPUT, "\n[%s]\n",
                         dn[0] ? dn : "(no DN)");
            for (i = 0; attr_list[i]; i++)
                print_values(ld, e, attr_list[i]);
            count++;
        }
        WLDAP32$ldap_msgfree(res);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d object(s) with DFSR/SFU data\n",
                 count);
    if (!count)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] neither msDFSR-* nor msSFU30* is populated (or "
                     "the server hid the attributes)\n");
    WLDAP32$ldap_unbind(ld);
}
