/*
 * ldapsearch-bofhound <filter> [attrs] [base] [max]
 *
 * LDAP search whose output is deliberately formatted for BOFHound:
 *   - records separated by 20 hyphens
 *   - "attribute: value" lines, multi-values joined with ", "
 *   - distinguishedName included for every object
 *   - objectGUID/objectSid rendered as strings
 *   - nTSecurityDescriptor and other binary values base64-encoded
 *   - terminated with "Retrieved N results"
 *
 * This makes the result ingestible by bofhound without running SharpHound.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "ldaphelpers.h"
#include "errhelp.h"

#define BOFHOUND_BOUNDARY "--------------------"
#define LINE_CAP 8192

static const char *default_attrs =
    "objectClass,objectGUID,objectSid,sAMAccountName,sAMAccountType,"
    "userAccountControl,primaryGroupID,memberOf,member,"
    "servicePrincipalName,dNSHostName,operatingSystem,"
    "operatingSystemVersion,description,mail,adminCount,"
    "whenCreated,whenChanged,lastLogonTimestamp,pwdLastSet,"
    "accountExpires,ms-Mcs-AdmPwdExpirationTime,"
    "nTSecurityDescriptor";

/* Secret/credential attributes are never rendered, even when requested. */
static int sensitive_attr(const char *name)
{
    static const char *deny[] = {
        "ms-Mcs-AdmPwd",
        "ms-Mcs-AdmPwdHistory",
        "msLAPS-Password",
        "msLAPS-EncryptedPassword",
        "msLAPS-PasswordHistory",
        "msLAPS-EncryptedPasswordHistory",
        "msDS-ManagedPassword",
        "msDS-KeyCredentialLink",
        "unicodePwd",
        "userPassword",
        "dBCSPwd",
        "lmPwdHistory",
        "ntPwdHistory",
        "supplementalCredentials"
    };
    int i;
    for (i = 0; i < (int)(sizeof(deny) / sizeof(deny[0])); i++) {
        if (bof_stricmp(name, deny[i]) == 0) return 1;
    }
    return 0;
}

static int bv_printable(const struct berval *bv)
{
    ULONG i;
    if (!bv || !bv->bv_val) return 0;
    for (i = 0; i < bv->bv_len; i++) {
        unsigned char c = (unsigned char)bv->bv_val[i];
        if (c < 0x20 && c != '\t') return 0;
    }
    return 1;
}

static int append(char *dst, int cap, int o, const char *s)
{
    if (!s) return o;
    while (*s && o < cap - 1) dst[o++] = *s++;
    dst[o] = 0;
    return o;
}

static void emit_b64_line(const char *name, const struct berval *bv)
{
    int need, total, o = 0;
    char *line;

    if (!bv || !bv->bv_val || bv->bv_len == 0) return;
    need = ((int)bv->bv_len + 2) / 3 * 4 + 1;
    total = bof_strlen(name) + 2 + need + 2;
    line = (char *)KERNEL32$VirtualAlloc(NULL, total,
                                         MEM_COMMIT | MEM_RESERVE,
                                         PAGE_READWRITE);
    if (!line) return;
    line[0] = 0;
    o = append(line, total, o, name);
    o = append(line, total, o, ": ");
    if (bof_b64_encode((const unsigned char *)bv->bv_val,
                       (int)bv->bv_len, line + o, total - o) < 0) {
        KERNEL32$VirtualFree(line, 0, MEM_RELEASE);
        return;
    }
    o = bof_strlen(line);
    line[o++] = '\n';
    line[o] = 0;
    BeaconPrintf(CALLBACK_OUTPUT, "%s", line);
    KERNEL32$VirtualFree(line, 0, MEM_RELEASE);
}

static void emit_guid(const char *name, const struct berval *bv)
{
    const unsigned char *p = (const unsigned char *)bv->bv_val;
    char guid[64];

    if (bv->bv_len < 16) {
        emit_b64_line(name, bv);
        return;
    }
    bof_snprintf(guid, sizeof(guid),
                 "%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                 (unsigned long)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24)),
                 (unsigned int)(p[4] | (p[5] << 8)),
                 (unsigned int)(p[6] | (p[7] << 8)),
                 p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
    BeaconPrintf(CALLBACK_OUTPUT, "%s: %s\n", name, guid);
}

static void emit_sid(const char *name, const struct berval *bv)
{
    LPSTR sid = NULL;
    if (bv->bv_len >= 8 &&
        ADVAPI32$ConvertSidToStringSidA((PSID)bv->bv_val, &sid) && sid) {
        BeaconPrintf(CALLBACK_OUTPUT, "%s: %s\n", name, sid);
        KERNEL32$LocalFree(sid);
    } else {
        emit_b64_line(name, bv);
    }
}

static void emit_values(const char *name, struct berval **vals)
{
    ULONG i, count;
    char line[LINE_CAP];
    int o = 0;

    if (!vals || !vals[0]) return;
    if (sensitive_attr(name)) return;
    count = WLDAP32$ldap_count_values_len(vals);

    if (bof_stricmp(name, "objectGUID") == 0) {
        emit_guid(name, vals[0]);
        return;
    }
    if (bof_stricmp(name, "objectSid") == 0) {
        emit_sid(name, vals[0]);
        return;
    }
    if (bof_stricmp(name, "nTSecurityDescriptor") == 0) {
        emit_b64_line(name, vals[0]);
        return;
    }
    for (i = 0; i < count; i++) {
        if (!bv_printable(vals[i])) {
            ULONG j;
            for (j = 0; j < count; j++) emit_b64_line(name, vals[j]);
            return;
        }
    }

    line[0] = 0;
    o = append(line, sizeof(line), o, name);
    o = append(line, sizeof(line), o, ": ");
    for (i = 0; i < count; i++) {
        ULONG j;
        if (i) o = append(line, sizeof(line), o, ", ");
        for (j = 0; j < vals[i]->bv_len && o < (int)sizeof(line) - 2; j++)
            line[o++] = vals[i]->bv_val[j];
        line[o] = 0;
    }
    if (o >= (int)sizeof(line) - 2)
        o = append(line, sizeof(line), o, "...");
    o = append(line, sizeof(line), o, "\n");
    BeaconPrintf(CALLBACK_OUTPUT, "%s", line);
}

void go(char *args, int alen)
{
    datap parser;
    char *filter = NULL, *attrarg = NULL, *basearg = NULL, *maxarg = NULL;
    int flen = 0, alen2 = 0, blen = 0, mlen = 0;
    char base[512] = "";
    char attr_copy[1024];
    PCHAR attrs[34];
    int nattrs = 0, max = 250, shown = 0;
    LDAP *ld;
    LDAPMessage *res = NULL;
    LDAPMessage *e;
    ULONG rc;

    BeaconDataParse(&parser, args, alen);
    filter  = BeaconDataExtract(&parser, &flen);
    attrarg = BeaconDataExtract(&parser, &alen2);
    basearg = BeaconDataExtract(&parser, &blen);
    maxarg  = BeaconDataExtract(&parser, &mlen);

    if (!filter || !filter[0]) filter = "(objectClass=*)";
    if (!attrarg || !attrarg[0]) attrarg = (char *)default_attrs;
    if (maxarg && maxarg[0]) max = bof_atoi(maxarg);
    if (max <= 0) max = 250;
    if (max > 5000) max = 5000;

    bof_strncpy(attr_copy, attrarg, sizeof(attr_copy));
    {
        char *p = attr_copy;
        while (p && *p && nattrs < 32) {
            char *comma;
            while (*p == ' ' || *p == '\t') p++;
            comma = bof_strchr(p, ',');
            if (comma) *comma = 0;
            bof_trim(p);
            if (*p) attrs[nattrs++] = p;
            if (!comma) break;
            p = comma + 1;
        }
    }
    attrs[nattrs] = NULL;
    if (nattrs == 0) {
        BeaconPrintf(CALLBACK_ERROR,
                     "ldapsearch-bofhound: no usable attribute list\n");
        return;
    }

    ld = bof_ldap_open_ex(&rc);
    if (!ld) {
        bof_error_ldap("ldap_init/bind", rc,
                       "cannot reach or authenticate to a domain controller");
        return;
    }

    if (basearg && basearg[0]) {
        bof_strncpy(base, basearg, sizeof(base));
    } else if (bof_ldap_default_nc_ex(ld, base, sizeof(base), &rc) != 0) {
        bof_error_ldap("rootDSE defaultNamingContext", rc,
                       "cannot read the default naming context");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] BOFHound LDAP output: filter=%s base=%s max=%d\n",
                 filter, base, max);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Secret attributes (password/key material) are omitted "
                 "even if explicitly requested.\n");

    rc = WLDAP32$ldap_search_ext_sA(ld, base, LDAP_SCOPE_SUBTREE, filter,
                                    attrs, 0, NULL, NULL, NULL, (ULONG)max,
                                    &res);
    if (rc != LDAP_SUCCESS && rc != LDAP_SIZELIMIT_EXCEEDED) {
        bof_error_ldap("ldap_search", rc, "search failed");
        WLDAP32$ldap_unbind(ld);
        return;
    }
    if (!res) {
        BeaconPrintf(CALLBACK_OUTPUT, "[!] no LDAP result object\n");
        WLDAP32$ldap_unbind(ld);
        return;
    }

    for (e = WLDAP32$ldap_first_entry(ld, res); e;
         e = WLDAP32$ldap_next_entry(ld, e)) {
        PCHAR dn = WLDAP32$ldap_get_dnA(ld, e);
        int i;

        BeaconPrintf(CALLBACK_OUTPUT, "%s\n", BOFHOUND_BOUNDARY);
        BeaconPrintf(CALLBACK_OUTPUT, "distinguishedName: %s\n",
                     dn ? dn : "");
        if (dn) WLDAP32$ldap_memfreeA(dn);

        for (i = 0; i < nattrs; i++) {
            struct berval **vals =
                WLDAP32$ldap_get_values_lenA(ld, e, attrs[i]);
            if (!vals) continue;
            emit_values(attrs[i], vals);
            WLDAP32$ldap_value_free_len(vals);
        }
        shown++;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "Retrieved %d results\n", shown);
    if (rc == LDAP_SIZELIMIT_EXCEEDED)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] size limit reached; rerun with a higher max or a "
                     "narrower filter\n");

    WLDAP32$ldap_msgfree(res);
    WLDAP32$ldap_unbind(ld);
}
