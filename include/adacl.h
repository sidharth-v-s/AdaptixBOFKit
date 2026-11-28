/*
 * AdaptixBOFKit - Active Directory DACL inspection helpers.
 *
 * AD returns nTSecurityDescriptor as a self-relative security descriptor.
 * These helpers turn the DACL into a compact ACE list so the ACL BOFs can
 * compare ACEs and fingerprints without carrying a full SD editor.
 */
#ifndef ADAPTIX_ADACL_H
#define ADAPTIX_ADACL_H

#include <windows.h>
#include <aclapi.h>
#include "bofdefs.h"
#include "helpers.h"

#define BOF_ACL_MAX 256

typedef struct {
    BYTE  sid[68];
    DWORD sidlen;
    DWORD mask;
    BYTE  type;
    BYTE  flags;
} bof_ace;

typedef struct {
    bof_ace e[BOF_ACL_MAX];
    int n;
} bof_acl;

static inline void bof_sid_to_str(const BYTE *sid, char *out, int outsz)
{
    LPSTR s = NULL;
    out[0] = 0;
    if (!sid) return;
    if (ADVAPI32$ConvertSidToStringSidA((PSID)sid, &s) && s) {
        bof_strncpy(out, s, outsz);
        KERNEL32$LocalFree(s);
    }
}

/* Best-effort account name for a SID; falls back to the SID string. */
static inline void bof_sid_to_name(const BYTE *sid, char *out, int outsz)
{
    char name[256], domain[256], sidstr[128];
    DWORD nlen = sizeof(name), dlen = sizeof(domain);
    SID_NAME_USE use;

    if (ADVAPI32$LookupAccountSidA(NULL, (PSID)sid, name, &nlen,
                                   domain, &dlen, &use) && name[0]) {
        if (domain[0])
            bof_snprintf(out, outsz, "%s\\%s", domain, name);
        else
            bof_strncpy(out, name, outsz);
        return;
    }
    bof_sid_to_str(sid, sidstr, sizeof(sidstr));
    bof_strncpy(out, sidstr[0] ? sidstr : "?", outsz);
}

/* Copy up to 'outsz' values of an LDAP attribute, skipping duplicates. */
static inline PSID bof_ace_sid(const ACE_HEADER *h)
{
    switch (h->AceType) {
    case ACCESS_ALLOWED_ACE_TYPE:
    case ACCESS_DENIED_ACE_TYPE:
    case SYSTEM_AUDIT_ACE_TYPE:
    case SYSTEM_ALARM_ACE_TYPE:
        return (PSID)&((ACCESS_ALLOWED_ACE *)h)->SidStart;
    case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
    case ACCESS_DENIED_OBJECT_ACE_TYPE:
    case SYSTEM_AUDIT_OBJECT_ACE_TYPE:
    case SYSTEM_ALARM_OBJECT_ACE_TYPE:
        return (PSID)&((ACCESS_ALLOWED_OBJECT_ACE *)h)->SidStart;
    }
    return NULL;
}

static inline int bof_acl_parse(const BYTE *sd, DWORD sdlen, bof_acl *out)
{
    SECURITY_DESCRIPTOR *desc = (SECURITY_DESCRIPTOR *)(void *)sd;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    WORD i;

    out->n = 0;
    if (!sd || sdlen < sizeof(SECURITY_DESCRIPTOR)) return -1;
    if (!ADVAPI32$GetSecurityDescriptorDacl(desc, &present, &dacl, &defaulted))
        return -1;
    if (!present || !dacl) return 0;

    for (i = 0; i < dacl->AceCount && out->n < BOF_ACL_MAX; i++) {
        LPVOID p = NULL;
        ACE_HEADER *h;
        PSID sid;
        DWORD slen;
        bof_ace *a;

        if (!ADVAPI32$GetAce(dacl, i, &p) || !p) continue;
        h = (ACE_HEADER *)p;
        sid = bof_ace_sid(h);
        if (!sid) continue;
        slen = ADVAPI32$GetLengthSid(sid);
        if (!slen || slen > sizeof(a->sid)) continue;

        a = &out->e[out->n];
        bof_memzero(a, sizeof(*a));
        bof_memcpy(a->sid, sid, slen);
        a->sidlen = slen;
        a->type = h->AceType;
        a->flags = h->AceFlags;
        switch (h->AceType) {
        case ACCESS_ALLOWED_ACE_TYPE:
        case ACCESS_DENIED_ACE_TYPE:
        case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
        case ACCESS_DENIED_OBJECT_ACE_TYPE:
            a->mask = ((ACCESS_ALLOWED_ACE *)h)->Mask;
            break;
        case SYSTEM_AUDIT_ACE_TYPE:
        case SYSTEM_ALARM_ACE_TYPE:
        case SYSTEM_AUDIT_OBJECT_ACE_TYPE:
        case SYSTEM_ALARM_OBJECT_ACE_TYPE:
            a->mask = ((SYSTEM_AUDIT_ACE *)h)->Mask;
            break;
        default:
            a->mask = 0;
            break;
        }
        out->n++;
    }
    return out->n;
}

static inline int bof_ace_is_allow(const bof_ace *a)
{
    return a->type == ACCESS_ALLOWED_ACE_TYPE ||
           a->type == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
           a->type == ACCESS_ALLOWED_CALLBACK_ACE_TYPE ||
           a->type == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE;
}

static inline int bof_ace_is_inherited(const bof_ace *a)
{
    return (a->flags & INHERITED_ACE) != 0;
}

static inline int bof_ace_sid_eq(const bof_ace *a, const BYTE *sid, DWORD sidlen)
{
    return a->sidlen == sidlen && bof_memcmp(a->sid, sid, sidlen) == 0;
}

/* FNV-1a style hash of one ACE, excluding the inheritance flag. */
static inline unsigned long long bof_ace_hash(const bof_ace *a)
{
    unsigned long long h = 1469598103934665603ULL;
    DWORD i;
    for (i = 0; i < a->sidlen; i++) {
        h ^= a->sid[i];
        h *= 1099511628211ULL;
    }
    h ^= (unsigned long long)a->mask;
    h *= 1099511628211ULL;
    h ^= (unsigned long long)a->type;
    h *= 1099511628211ULL;
    return h;
}

/* Order-independent fingerprint of the non-inherited DACL ACEs. */
static inline unsigned long long bof_acl_fingerprint(const bof_acl *acl)
{
    unsigned long long sum = 0, x = 0;
    int i;
    for (i = 0; i < acl->n; i++) {
        unsigned long long h;
        if (bof_ace_is_inherited(&acl->e[i])) continue;
        h = bof_ace_hash(&acl->e[i]);
        sum += h;
        x ^= h;
    }
    return sum ^ (x << 1);
}

static inline int bof_acl_has_ace(const bof_acl *acl, const bof_ace *ace)
{
    int i;
    for (i = 0; i < acl->n; i++) {
        const bof_ace *b = &acl->e[i];
        if (bof_ace_is_inherited(b) != bof_ace_is_inherited(ace)) continue;
        if (b->mask == ace->mask && b->type == ace->type &&
            b->sidlen == ace->sidlen &&
            bof_memcmp(b->sid, ace->sid, ace->sidlen) == 0)
            return 1;
    }
    return 0;
}

static inline const char *bof_ace_type_name(BYTE t)
{
    switch (t) {
    case ACCESS_ALLOWED_ACE_TYPE:          return "ALLOW";
    case ACCESS_DENIED_ACE_TYPE:           return "DENY";
    case SYSTEM_AUDIT_ACE_TYPE:            return "AUDIT";
    case SYSTEM_ALARM_ACE_TYPE:            return "ALARM";
    case ACCESS_ALLOWED_OBJECT_ACE_TYPE:   return "ALLOW-OBJ";
    case ACCESS_DENIED_OBJECT_ACE_TYPE:    return "DENY-OBJ";
    case SYSTEM_AUDIT_OBJECT_ACE_TYPE:     return "AUDIT-OBJ";
    case ACCESS_ALLOWED_CALLBACK_ACE_TYPE: return "ALLOW-CB";
    }
    return "OTHER";
}

#endif /* ADAPTIX_ADACL_H */
