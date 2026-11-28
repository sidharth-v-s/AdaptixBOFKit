/*
 * bof-iptables [all|block|inbound|outbound]
 *
 * Enumerate Windows Filtering Platform filters together with their
 * conditions, which is what bof-wfpenum does not show:
 *
 *   - remote/local IP addresses and address masks (CIDR ranges)
 *   - remote/local port ranges
 *   - IP protocol, application ID, user/package SID conditions
 *
 * The point is to see the rules that would block an implant's traffic.
 * WFP callout drivers are listed too, since a third-party firewall or EDR
 * network sensor registers one.  MinGW's fwpmu.h omits the condition GUIDs,
 * so the well-known values are defined locally.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001
#endif

static const GUID bof_cond_ip_local_address =
    { 0xd9ee00de, 0xc1ef, 0x4617, { 0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57 } };
static const GUID bof_cond_ip_remote_address =
    { 0xb235ae9a, 0x1d64, 0x49b8, { 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45 } };
static const GUID bof_cond_ip_protocol =
    { 0x3971ef2b, 0x623e, 0x4f9a, { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 } };
static const GUID bof_cond_ip_local_port =
    { 0x0c1ba1af, 0x5765, 0x453f, { 0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b } };
static const GUID bof_cond_ip_remote_port =
    { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b } };
static const GUID bof_cond_ale_app_id =
    { 0xd78e1e87, 0x8644, 0x4ea5, { 0x94, 0x37, 0x2a, 0xfc, 0xda, 0xa1, 0xdd, 0x99 } };
static const GUID bof_cond_ale_user_id =
    { 0xaf043a0a, 0xb34d, 0x4f86, { 0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66 } };
static const GUID bof_cond_ale_package_id =
    { 0x71bc78fa, 0xf17c, 0x4997, { 0xa6, 0x02, 0x6a, 0xbb, 0x26, 0x1f, 0x35, 0x1c } };

static int guid_eq(const GUID *a, const GUID *b)
{
    return a->Data1 == b->Data1 && a->Data2 == b->Data2 &&
           a->Data3 == b->Data3 &&
           bof_memcmp(a->Data4, b->Data4, 8) == 0;
}

static const char *cond_name(const GUID *g)
{
    if (guid_eq(g, &bof_cond_ip_local_address))  return "IP_LOCAL_ADDRESS";
    if (guid_eq(g, &bof_cond_ip_remote_address)) return "IP_REMOTE_ADDRESS";
    if (guid_eq(g, &bof_cond_ip_protocol))       return "IP_PROTOCOL";
    if (guid_eq(g, &bof_cond_ip_local_port))     return "IP_LOCAL_PORT";
    if (guid_eq(g, &bof_cond_ip_remote_port))    return "IP_REMOTE_PORT";
    if (guid_eq(g, &bof_cond_ale_app_id))        return "ALE_APP_ID";
    if (guid_eq(g, &bof_cond_ale_user_id))       return "ALE_USER_ID";
    if (guid_eq(g, &bof_cond_ale_package_id))    return "ALE_PACKAGE_ID";
    return NULL;
}

static const char *action_name(UINT32 type)
{
    switch (type) {
    case FWP_ACTION_BLOCK:               return "BLOCK";
    case FWP_ACTION_PERMIT:              return "PERMIT";
    case FWP_ACTION_CALLOUT_TERMINATING: return "CALL-TERM";
    case FWP_ACTION_CALLOUT_INSPECTION:  return "CALL-INSP";
    case FWP_ACTION_CALLOUT_UNKNOWN:     return "CALL";
    case FWP_ACTION_CONTINUE:            return "CONT";
    }
    return "OTHER";
}

static const char *proto_name(UINT32 p)
{
    switch (p) {
    case 1:  return "icmp";
    case 6:  return "tcp";
    case 17: return "udp";
    case 41: return "ipv6";
    case 47: return "gre";
    case 50: return "esp";
    case 51: return "ah";
    case 58: return "icmpv6";
    case 132: return "sctp";
    }
    return NULL;
}

static void ip4_str(UINT32 addr, char *out, int outsz)
{
    unsigned char *b = (unsigned char *)&addr;
    bof_snprintf(out, outsz, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static void blob_str(const FWP_BYTE_BLOB *b, char *out, int outsz)
{
    int i, n;
    out[0] = 0;
    if (!b || !b->data) return;
    n = (int)(b->size / 2);
    if (n > outsz - 1) n = outsz - 1;
    for (i = 0; i < n; i++) {
        wchar_t c = ((const wchar_t *)b->data)[i];
        if (!c) break;
        out[i] = (c > 0 && c < 0x80) ? (char)c : '?';
    }
    out[i] = 0;
}

static void value_str(const FWP_CONDITION_VALUE0 *v, const char *name,
                      char *out, int outsz)
{
    out[0] = 0;
    switch (v->type) {
    case FWP_UINT8:
        if (name && bof_strcmp(name, "IP_PROTOCOL") == 0) {
            const char *p = proto_name(v->uint8);
            bof_snprintf(out, outsz, "%u%s%s", (unsigned)v->uint8,
                         p ? "/" : "", p ? p : "");
        } else {
            bof_snprintf(out, outsz, "%u", (unsigned)v->uint8);
        }
        break;
    case FWP_UINT16:
        bof_snprintf(out, outsz, "%u", (unsigned)v->uint16);
        break;
    case FWP_UINT32:
        if (name && bof_strcmp(name, "IP_PROTOCOL") == 0) {
            const char *p = proto_name(v->uint32);
            bof_snprintf(out, outsz, "%lu%s%s", (unsigned long)v->uint32,
                         p ? "/" : "", p ? p : "");
        } else {
            bof_snprintf(out, outsz, "%lu", (unsigned long)v->uint32);
        }
        break;
    case FWP_UINT64:
        bof_snprintf(out, outsz, "%llu",
                     v->uint64 ? (unsigned long long)*v->uint64 : 0ULL);
        break;
    case FWP_V4_ADDR_MASK: {
        char ip[32], mask[32];
        if (!v->v4AddrMask) { bof_strncpy(out, "?", outsz); break; }
        ip4_str(v->v4AddrMask->addr, ip, sizeof(ip));
        ip4_str(v->v4AddrMask->mask, mask, sizeof(mask));
        bof_snprintf(out, outsz, "%s / %s", ip, mask);
        break;
    }
    case FWP_V6_ADDR_MASK: {
        int i;
        char *p = out;
        if (!v->v6AddrMask) { bof_strncpy(out, "?", outsz); break; }
        for (i = 0; i < 16 && p - out < outsz - 3; i++) {
            bof_hex(v->v6AddrMask->addr[i], 2, p);
            p += 2;
            if (i < 15 && (i & 1)) *p++ = ':';
        }
        *p = 0;
        if (v->v6AddrMask->prefixLength) {
            bof_snprintf(p, outsz - (int)(p - out), "/%u",
                         (unsigned)v->v6AddrMask->prefixLength);
        }
        break;
    }
    case FWP_RANGE_TYPE: {
        char lo[64], hi[64];
        const FWP_VALUE0 *vl, *vh;
        if (!v->rangeValue) { bof_strncpy(out, "?", outsz); break; }
        vl = &v->rangeValue->valueLow;
        vh = &v->rangeValue->valueHigh;
        switch (vl->type) {
        case FWP_UINT8:
            bof_snprintf(lo, sizeof(lo), "%u", (unsigned)vl->uint8); break;
        case FWP_UINT16:
            bof_snprintf(lo, sizeof(lo), "%u", (unsigned)vl->uint16); break;
        case FWP_UINT32:
            bof_snprintf(lo, sizeof(lo), "%lu", (unsigned long)vl->uint32); break;
        case FWP_UINT64:
            bof_snprintf(lo, sizeof(lo), "%llu",
                         vl->uint64 ? (unsigned long long)*vl->uint64 : 0ULL); break;
        default:
            bof_strncpy(lo, "?", sizeof(lo)); break;
        }
        switch (vh->type) {
        case FWP_UINT8:
            bof_snprintf(hi, sizeof(hi), "%u", (unsigned)vh->uint8); break;
        case FWP_UINT16:
            bof_snprintf(hi, sizeof(hi), "%u", (unsigned)vh->uint16); break;
        case FWP_UINT32:
            bof_snprintf(hi, sizeof(hi), "%lu", (unsigned long)vh->uint32); break;
        case FWP_UINT64:
            bof_snprintf(hi, sizeof(hi), "%llu",
                         vh->uint64 ? (unsigned long long)*vh->uint64 : 0ULL); break;
        default:
            bof_strncpy(hi, "?", sizeof(hi)); break;
        }
        bof_snprintf(out, outsz, "%s - %s", lo, hi);
        break;
    }
    case FWP_UNICODE_STRING_TYPE:
        if (v->unicodeString) bof_w2a(v->unicodeString, out, outsz);
        else bof_strncpy(out, "-", outsz);
        break;
    case FWP_BYTE_BLOB_TYPE:
        blob_str(v->byteBlob, out, outsz);
        if (!out[0]) bof_snprintf(out, outsz, "blob %lu byte(s)",
                                  v->byteBlob ? (unsigned long)v->byteBlob->size : 0UL);
        break;
    case FWP_SID:
        bof_strncpy(out, "<SID>", outsz);
        break;
    default:
        bof_snprintf(out, outsz, "<type %d>", (int)v->type);
        break;
    }
}

static void wide_str(const wchar_t *src, char *dst, int dstsz)
{
    if (src) bof_w2a(src, dst, dstsz);
    else dst[0] = 0;
}

static void enum_filters(HANDLE engine, int mode)
{
    HANDLE eh = NULL;
    FWPM_FILTER0 **entries = NULL;
    UINT32 n = 0, i;
    DWORD rc;
    int shown = 0, blocks = 0, permits = 0, remote_rules = 0;

    rc = FWPUCLNT$FwpmFilterCreateEnumHandle0(engine, NULL, &eh);
    if (rc != 0 || !eh) {
        bof_error_win32("FwpmFilterCreateEnumHandle", (DWORD)rc,
                        "WFP filter enumeration needs an elevated context");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[WFP filters and conditions]\n");
    for (;;) {
        n = 0;
        entries = NULL;
        rc = FWPUCLNT$FwpmFilterEnum0(engine, eh, 50, &entries, &n);
        if (rc != 0 || n == 0) break;

        for (i = 0; i < n; i++) {
            FWPM_FILTER0 *f = entries[i];
            char name[256], desc[256];
            int is_block = (f->action.type == FWP_ACTION_BLOCK ||
                            f->action.type == FWP_ACTION_CALLOUT_TERMINATING);
            int has_remote = 0;
            UINT32 c;

            if (mode == 1 && !is_block) continue;
            if (shown >= 400) break;

            if (is_block) blocks++; else permits++;

            wide_str(f->displayData.name, name, sizeof(name));
            wide_str(f->displayData.description, desc, sizeof(desc));

            for (c = 0; c < f->numFilterConditions; c++) {
                if (guid_eq(&f->filterCondition[c].fieldKey,
                            &bof_cond_ip_remote_address))
                    has_remote = 1;
            }

            BeaconPrintf(CALLBACK_OUTPUT, "  id=%-6llu %-9s conds=%lu  %s\n",
                         (unsigned long long)f->filterId,
                         action_name(f->action.type),
                         (unsigned long)f->numFilterConditions,
                         name[0] ? name : (desc[0] ? desc : "(unnamed)"));
            if (name[0] && desc[0])
                BeaconPrintf(CALLBACK_OUTPUT, "    desc : %s\n", desc);

            for (c = 0; c < f->numFilterConditions && c < 24; c++) {
                const FWPM_FILTER_CONDITION0 *fc = &f->filterCondition[c];
                const char *cn = cond_name(&fc->fieldKey);
                char val[256];
                value_str(&fc->conditionValue, cn, val, sizeof(val));
                if (cn) {
                    BeaconPrintf(CALLBACK_OUTPUT, "    %-18s == %s\n", cn, val);
                } else {
                    char g[64];
                    char *p = g;
                    int k;
                    *p++ = '{';
                    bof_hex(fc->fieldKey.Data1, 8, p); p += 8; *p++ = '-';
                    bof_hex(fc->fieldKey.Data2, 4, p); p += 4; *p++ = '-';
                    bof_hex(fc->fieldKey.Data3, 4, p); p += 4; *p++ = '-';
                    for (k = 0; k < 2; k++) { bof_hex(fc->fieldKey.Data4[k], 2, p); p += 2; }
                    *p++ = '-';
                    for (k = 2; k < 8; k++) { bof_hex(fc->fieldKey.Data4[k], 2, p); p += 2; }
                    *p++ = '}'; *p = 0;
                    BeaconPrintf(CALLBACK_OUTPUT, "    %s == %s\n", g, val);
                }
            }

            if (has_remote) remote_rules++;
            shown++;
        }
        FWPUCLNT$FwpmFreeMemory0((void **)&entries);
        if (shown >= 400) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... output truncated at 400 filters\n");
            break;
        }
    }

    FWPUCLNT$FwpmFilterDestroyEnumHandle0(engine, eh);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d filter(s) shown: %d block/callout-terminating, "
                 "%d permit, %d with remote-address conditions\n\n",
                 shown, blocks, permits, remote_rules);
}

static void enum_callouts(HANDLE engine)
{
    HANDLE eh = NULL;
    FWPM_CALLOUT0 **entries = NULL;
    UINT32 n = 0, i;
    DWORD rc;
    int shown = 0;

    rc = FWPUCLNT$FwpmCalloutCreateEnumHandle0(engine, NULL, &eh);
    if (rc != 0 || !eh) {
        bof_error_win32("FwpmCalloutCreateEnumHandle", (DWORD)rc,
                        "cannot enumerate WFP callout drivers");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[WFP callout drivers]\n");
    for (;;) {
        n = 0;
        entries = NULL;
        rc = FWPUCLNT$FwpmCalloutEnum0(engine, eh, 50, &entries, &n);
        if (rc != 0 || n == 0) break;
        for (i = 0; i < n; i++) {
            FWPM_CALLOUT0 *co = entries[i];
            char name[256], desc[256];
            wide_str(co->displayData.name, name, sizeof(name));
            wide_str(co->displayData.description, desc, sizeof(desc));
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  callout=%-6llu flags=0x%08lx  %s%s%s\n",
                         (unsigned long long)co->calloutId,
                         (unsigned long)co->flags,
                         name[0] ? name : "(unnamed)",
                         desc[0] ? "  - " : "", desc[0] ? desc : "");
            shown++;
        }
        FWPUCLNT$FwpmFreeMemory0((void **)&entries);
    }
    FWPUCLNT$FwpmCalloutDestroyEnumHandle0(engine, eh);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %d callout(s)\n", shown);
}

void go(char *args, int alen)
{
    datap parser;
    char *op = "", opbuf[32];
    int len;
    int mode = 0;
    HANDLE engine = NULL;
    FWPM_SESSION0 session;
    DWORD rc;

    if (args && alen > 0) {
        BeaconDataParse(&parser, args, alen);
        op = BeaconDataExtract(&parser, &len);
        if (op) bof_strncpy(opbuf, op, sizeof(opbuf)); else opbuf[0] = 0;
        op = opbuf;
    }
    if (op[0] && bof_stricmp(op, "all") != 0) {
        if (bof_stricmp(op, "block") == 0 || bof_stricmp(op, "blocked") == 0) {
            mode = 1;
        } else if (bof_stricmp(op, "inbound") == 0 ||
                   bof_stricmp(op, "outbound") == 0) {
            /* Layer filtering is not applied: conditions still show direction. */
            mode = 0;
        } else {
            BeaconPrintf(CALLBACK_ERROR,
                         "usage: iptables [all|block|inbound|outbound]\n");
            return;
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ WFP filter conditions ================\n");
    bof_memzero(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    rc = FWPUCLNT$FwpmEngineOpen0(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL,
                                  &session, &engine);
    if (rc != 0 || !engine) {
        bof_error_win32("FwpmEngineOpen", (DWORD)rc,
                        "opening the WFP engine requires local admin");
        return;
    }

    enum_filters(engine, mode);
    enum_callouts(engine);
    FWPUCLNT$FwpmEngineClose0(engine);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] conditions show only the first 24 per filter; "
                 "filter weights and provider keys are in bof-wfpenum\n");
}
