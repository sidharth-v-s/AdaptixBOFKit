/*
 * bof-icmpscan <target> [timeout_ms]
 *
 * ICMP echo sweep using IcmpSendEcho (no raw sockets, no DNS).  Target
 * accepts a single address, a CIDR (192.168.1.0/24) or a range
 * (192.168.1.10-192.168.1.60).
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define MAX_HOSTS 1024

static int parse_ipv4(const char *s, unsigned int *host)
{
    unsigned int a, b, c, d;
    int n = 0;
    if (!s) return -1;
    while (*s == ' ') s++;
    if (s[0] < '0' || s[0] > '9') return -1;
    {
        const char *p = s;
        a = 0; while (*p >= '0' && *p <= '9') { a = a * 10 + (*p - '0'); p++; n++; }
        if (*p != '.') return -1;
        p++;
        b = 0; while (*p >= '0' && *p <= '9') { b = b * 10 + (*p - '0'); p++; n++; }
        if (*p != '.') return -1;
        p++;
        c = 0; while (*p >= '0' && *p <= '9') { c = c * 10 + (*p - '0'); p++; n++; }
        if (*p != '.') return -1;
        p++;
        d = 0; while (*p >= '0' && *p <= '9') { d = d * 10 + (*p - '0'); p++; n++; }
    }
    if (a > 255 || b > 255 || c > 255 || d > 255) return -1;
    *host = (a << 24) | (b << 16) | (c << 8) | d;
    return 0;
}

static int ping(HANDLE icmp, unsigned int host, int timeout,
                unsigned long *rtt, unsigned char *ttl)
{
    IPAddr addr = (IPAddr)bof_ntohl(host);
    char req[8] = "BOF";
    unsigned char reply[1024];
    DWORD rc;

    bof_memzero(reply, sizeof(reply));
    rc = IPHLPAPI$IcmpSendEcho(icmp, addr, req, sizeof(req), NULL,
                               reply, sizeof(reply), (DWORD)timeout);
    if (rc == 0) return 0;
    {
        ICMP_ECHO_REPLY *r = (ICMP_ECHO_REPLY *)reply;
        if (r->Status != IP_SUCCESS) return 0;
        *rtt = r->RoundTripTime;
        *ttl = r->Options.Ttl;
        return 1;
    }
}

void go(char *args, int alen)
{
    datap parser;
    char *target;
    int tlen = 0, timeout = 1000;
    unsigned int start = 0, end = 0, cur;
    HANDLE icmp;
    int alive = 0, total = 0;
    char ip[32];

    BeaconDataParse(&parser, args, alen);
    target = BeaconDataExtract(&parser, &tlen);
    timeout = BeaconDataInt(&parser);
    if (!target || !target[0]) {
        BeaconPrintf(CALLBACK_ERROR,
                     "usage: icmpscan <ip|cidr|start-end> [timeout_ms]\n");
        return;
    }
    if (timeout < 100) timeout = 100;
    if (timeout > 10000) timeout = 10000;

    {
        char *slash = bof_strchr(target, '/');
        char *dash = bof_strchr(target, '-');
        if (slash) {
            char base[64];
            int prefix = bof_atoi(slash + 1);
            int n = (int)(slash - target);
            unsigned int mask;
            if (n <= 0 || n >= (int)sizeof(base)) {
                bof_error_text("target parse", "CIDR base too long");
                return;
            }
            bof_memcpy(base, target, n);
            base[n] = 0;
            if (parse_ipv4(base, &start) != 0 || prefix < 0 || prefix > 32) {
                bof_error_text("target parse", "invalid CIDR");
                return;
            }
            if (prefix == 32) {
                end = start;
            } else if (prefix == 0) {
                start = 0; end = 0xffffffffu;
            } else {
                mask = (prefix == 0) ? 0 : (0xffffffffu << (32 - prefix));
                start &= mask;
                end = start | ~mask;
            }
        } else if (dash) {
            char left[64];
            int n = (int)(dash - target);
            if (n <= 0 || n >= (int)sizeof(left)) {
                bof_error_text("target parse", "range start too long");
                return;
            }
            bof_memcpy(left, target, n);
            left[n] = 0;
            if (parse_ipv4(left, &start) != 0 || parse_ipv4(dash + 1, &end) != 0) {
                bof_error_text("target parse", "invalid address range");
                return;
            }
            if (end < start) {
                unsigned int t = start; start = end; end = t;
            }
        } else {
            if (parse_ipv4(target, &start) != 0) {
                bof_error_text("target parse", "invalid IPv4 address");
                return;
            }
            end = start;
        }
    }

    if ((unsigned long long)end - start + 1ULL > MAX_HOSTS) {
        bof_error_text("target parse", "range too large; limit is 1024 hosts");
        return;
    }

    icmp = IPHLPAPI$IcmpCreateFile();
    if (icmp == INVALID_HANDLE_VALUE) {
        bof_error_win32("IcmpCreateFile", KERNEL32$GetLastError(),
                        "ICMP helper cannot open a handle; check firewall/raw socket policy");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ ICMP sweep ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %s  timeout=%dms\n", target, timeout);

    for (cur = start; ; cur++) {
        unsigned long rtt = 0;
        unsigned char ttl = 0;
        total++;
        if (ping(icmp, cur, timeout, &rtt, &ttl)) {
            bof_ipv4(cur, ip);
            BeaconPrintf(CALLBACK_OUTPUT, "  %-16s alive  rtt=%-4lums ttl=%u\n",
                         ip, rtt, (unsigned)ttl);
            alive++;
        }
        if (cur == end) break;
    }

    IPHLPAPI$IcmpCloseHandle(icmp);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d/%d host(s) responded\n", alive, total);
}
