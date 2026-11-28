/*
 * bof-arpspoofcheck
 *
 * Compare the live ARP table with the gateways reported by GetAdaptersInfo
 * and flag the classic ARP-poisoning patterns:
 *
 *   - one IP address with more than one MAC (conflicting ARP entries)
 *   - one MAC address claiming many IPs (flood / MITM behaviour)
 *   - a gateway MAC that is multicast, broadcast or locally administered
 *   - a gateway with no ARP entry at all
 *
 * This is a fast heuristic, not a passive sniffer: it reads the cache the
 * host already has, so a very recent poisoning may not appear yet.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define MAX_ARP 512
#define FLOOD_THRESHOLD 8

typedef struct {
    DWORD ip;
    BYTE mac[8];
    DWORD maclen;
    DWORD type;
    int printed;
} arp_row;

typedef struct {
    arp_row row[MAX_ARP];
    int n;
} arp_table;

static void mac_str(const BYTE *m, DWORD len, char *out, int outsz)
{
    static const char hexd[] = "0123456789abcdef";
    char *p = out;
    DWORD i;
    if (!len || len > 8) {
        bof_strncpy(out, "-", outsz);
        return;
    }
    for (i = 0; i < len && (p - out) < outsz - 4; i++) {
        if (i) *p++ = '-';
        *p++ = hexd[(m[i] >> 4) & 0xf];
        *p++ = hexd[m[i] & 0xf];
    }
    *p = 0;
}

static int mac_eq(const BYTE *a, DWORD alen, const BYTE *b, DWORD blen)
{
    if (alen != blen) return 0;
    return bof_memcmp(a, b, alen) == 0;
}

static int load_arp(arp_table *t)
{
    ULONG size = 0;
    PMIB_IPNETTABLE table = NULL;
    DWORD rc;
    DWORD i;

    t->n = 0;
    rc = IPHLPAPI$GetIpNetTable(NULL, &size, FALSE);
    if (rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_SUCCESS) {
        bof_error_win32("GetIpNetTable(size)", rc,
                        "the ARP table could not be sized");
        return -1;
    }
    if (size == 0) size = 4096;
    table = (PMIB_IPNETTABLE)KERNEL32$VirtualAlloc(NULL, size,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!table) return -1;
    rc = IPHLPAPI$GetIpNetTable(table, &size, FALSE);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("GetIpNetTable", rc,
                        "reading the ARP cache failed");
        KERNEL32$VirtualFree(table, 0, MEM_RELEASE);
        return -1;
    }

    for (i = 0; i < table->dwNumEntries && t->n < MAX_ARP; i++) {
        MIB_IPNETROW *r = &table->table[i];
        arp_row *e = &t->row[t->n++];
        e->ip = r->dwAddr;
        e->maclen = r->dwPhysAddrLen > 8 ? 8 : r->dwPhysAddrLen;
        bof_memzero(e->mac, sizeof(e->mac));
        bof_memcpy(e->mac, r->bPhysAddr, e->maclen);
        e->type = r->dwType;
        e->printed = 0;
    }
    KERNEL32$VirtualFree(table, 0, MEM_RELEASE);
    return (int)t->n;
}

static const char *entry_type(DWORD t)
{
    switch (t) {
    case MIB_IPNET_TYPE_OTHER:   return "other";
    case MIB_IPNET_TYPE_INVALID: return "invalid";
    case MIB_IPNET_TYPE_DYNAMIC: return "dynamic";
    case MIB_IPNET_TYPE_STATIC:  return "static";
    }
    return "?";
}

static int ip_in_table(const arp_table *t, DWORD ip)
{
    int i;
    for (i = 0; i < t->n; i++)
        if (t->row[i].ip == ip) return 1;
    return 0;
}

static int mac_for_ip(const arp_table *t, DWORD ip, BYTE *mac, DWORD *maclen)
{
    int i;
    for (i = 0; i < t->n; i++) {
        if (t->row[i].ip == ip) {
            bof_memcpy(mac, t->row[i].mac, 8);
            *maclen = t->row[i].maclen;
            return i;
        }
    }
    return -1;
}

static int mac_use_count(const arp_table *t, const BYTE *mac, DWORD maclen)
{
    int i, n = 0;
    for (i = 0; i < t->n; i++)
        if (mac_eq(t->row[i].mac, t->row[i].maclen, mac, maclen)) n++;
    return n;
}

static int duplicate_ip_check(const arp_table *t)
{
    int i, j, hits = 0;
    for (i = 0; i < t->n; i++) {
        if (t->row[i].printed) continue;
        for (j = i + 1; j < t->n; j++) {
            if (t->row[j].ip != t->row[i].ip) continue;
            if (!mac_eq(t->row[i].mac, t->row[i].maclen,
                        t->row[j].mac, t->row[j].maclen)) {
                char ip[32], ma[32], mb[32];
                bof_ipv4(bof_ntohl(t->row[i].ip), ip);
                mac_str(t->row[i].mac, t->row[i].maclen, ma, sizeof(ma));
                mac_str(t->row[j].mac, t->row[j].maclen, mb, sizeof(mb));
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  [!] conflicting ARP for %s: %s vs %s\n",
                             ip, ma, mb);
                hits++;
            }
        }
    }
    return hits;
}

static int flood_check(const arp_table *t)
{
    int i, j, hits = 0;
    for (i = 0; i < t->n; i++) {
        int count = 0;
        if (t->row[i].maclen != 6) continue;
        for (j = 0; j < t->n; j++)
            if (mac_eq(t->row[j].mac, t->row[j].maclen,
                       t->row[i].mac, t->row[i].maclen)) count++;
        if (count >= FLOOD_THRESHOLD) {
            char ma[32];
            int already = 0;
            for (j = 0; j < i; j++)
                if (mac_eq(t->row[j].mac, t->row[j].maclen,
                           t->row[i].mac, t->row[i].maclen)) already = 1;
            if (!already) {
                mac_str(t->row[i].mac, t->row[i].maclen, ma, sizeof(ma));
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  [!] MAC %s claims %d ARP entries "
                             "(possible poisoning/flood)\n", ma, count);
                hits++;
            }
        }
    }
    return hits;
}

static int gateway_check(const arp_table *t)
{
    ULONG size = 0;
    PIP_ADAPTER_INFO ai = NULL;
    DWORD rc;
    int gateways = 0, problems = 0;

    rc = IPHLPAPI$GetAdaptersInfo(NULL, &size);
    if (rc != ERROR_BUFFER_OVERFLOW && rc != ERROR_SUCCESS) {
        bof_error_win32("GetAdaptersInfo(size)", rc,
                        "the adapter list could not be sized");
        return -1;
    }
    if (!size) size = 16384;
    ai = (PIP_ADAPTER_INFO)KERNEL32$VirtualAlloc(NULL, size,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ai) return -1;
    rc = IPHLPAPI$GetAdaptersInfo(ai, &size);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("GetAdaptersInfo", rc,
                        "reading the adapter list failed");
        KERNEL32$VirtualFree(ai, 0, MEM_RELEASE);
        return -1;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[gateway ARP verification]\n");
    {
        PIP_ADAPTER_INFO a;
        for (a = ai; a; a = a->Next) {
            char amac[32];
            PIP_ADDR_STRING gw;
            mac_str(a->Address, a->AddressLength, amac, sizeof(amac));
            for (gw = &a->GatewayList; gw; gw = gw->Next) {
                const char *gws = gw->IpAddress.String;
                DWORD gwip;
                BYTE mac[8];
                DWORD maclen = 0;
                int idx;

                if (!gws || !gws[0] || bof_strcmp(gws, "0.0.0.0") == 0)
                    continue;
                gateways++;
                gwip = WS2_32$inet_addr(gws);
                idx = mac_for_ip(t, gwip, mac, &maclen);
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  adapter %-28s %s  gateway %-15s ",
                             a->Description, amac, gws);
                if (idx < 0) {
                    BeaconPrintf(CALLBACK_OUTPUT, "-> no ARP entry\n");
                    continue;
                }
                {
                    char gm[32];
                    int uses;
                    mac_str(mac, maclen, gm, sizeof(gm));
                    uses = mac_use_count(t, mac, maclen);
                    BeaconPrintf(CALLBACK_OUTPUT,
                                 "-> %s (%s, %d IP%s)\n",
                                 gm, entry_type(t->row[idx].type), uses,
                                 uses == 1 ? "" : "s");
                    if (maclen == 6 && (mac[0] & 0x01)) {
                        BeaconPrintf(CALLBACK_OUTPUT,
                                     "      [!] gateway MAC is multicast/broadcast\n");
                        problems++;
                    } else if (maclen == 6 && (mac[0] & 0x02)) {
                        BeaconPrintf(CALLBACK_OUTPUT,
                                     "      [!] gateway MAC is locally administered "
                                     "(unusual for a real router)\n");
                        problems++;
                    }
                    if (uses >= FLOOD_THRESHOLD) {
                        BeaconPrintf(CALLBACK_OUTPUT,
                                     "      [!] gateway MAC is shared by %d IPs\n",
                                     uses);
                        problems++;
                    }
                }
            }
        }
    }

    KERNEL32$VirtualFree(ai, 0, MEM_RELEASE);
    BeaconPrintf(CALLBACK_OUTPUT, "  %d gateway(s), %d gateway anomaly(ies)\n",
                 gateways, problems);
    return problems;
}

void go(char *args, int alen)
{
    arp_table t;
    int loaded, dup, flood, gw;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ ARP spoof check ================\n");
    loaded = load_arp(&t);
    if (loaded < 0) return;
    BeaconPrintf(CALLBACK_OUTPUT, "[ARP cache] %d entr%s\n",
                 loaded, loaded == 1 ? "y" : "ies");

    dup = duplicate_ip_check(&t);
    flood = flood_check(&t);
    gw = gateway_check(&t);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d duplicate-IP, %d flood-like, %d gateway anomaly(ies)\n",
                 dup, flood, gw < 0 ? 0 : gw);
    if (!dup && !flood && (!gw || gw < 0))
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] no obvious ARP poisoning indicator in the local cache\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] heuristic only: passive ARP monitoring is needed for "
                 "active poisoning detection\n");
    if (ip_in_table(&t, 0))
        BeaconPrintf(CALLBACK_OUTPUT, "[*] note: 0.0.0.0 is present in the cache\n");
}
