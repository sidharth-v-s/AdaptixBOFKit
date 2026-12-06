/*
 * bof-mitm6-check
 *
 * Assess whether the host is a viable mitm6 / rogue-DHCPv6 target:
 *   - IPv6 enabled and at least one non-loopback IPv6 address present
 *   - DisabledComponents does not disable IPv6
 *   - LLMNR/NBT-NS multicast still enabled
 *   - WPAD auto-proxy or an explicit proxy is configured
 *
 * This is a configuration check, not a packet capture.  Read-only.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const char *TCPIP6 = "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters";
static const char *DNS_POLICY = "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient";
static const char *DNSCACHE = "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters";

static int ipv6_addresses(void)
{
    ULONG size = 16 * 1024, flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                    GAA_FLAG_SKIP_DNS_SERVER;
    IP_ADAPTER_ADDRESSES *addrs = NULL;
    IP_ADAPTER_ADDRESSES *a;
    int count = 0;

    addrs = (IP_ADAPTER_ADDRESSES *)KERNEL32$VirtualAlloc(NULL, size,
                                                           MEM_COMMIT | MEM_RESERVE,
                                                           PAGE_READWRITE);
    if (!addrs) return -1;
    if (IPHLPAPI$GetAdaptersAddresses(AF_INET6, flags, NULL, addrs, &size) != NO_ERROR) {
        KERNEL32$VirtualFree(addrs, 0, MEM_RELEASE);
        return -1;
    }

    for (a = addrs; a; a = a->Next) {
        IP_ADAPTER_UNICAST_ADDRESS *u;
        if (a->OperStatus != IfOperStatusUp) continue;
        for (u = a->FirstUnicastAddress; u; u = u->Next) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)u->Address.lpSockaddr;
            unsigned char *b;
            int scope = 0;
            if (!s6 || s6->sin6_family != AF_INET6) continue;
            b = (unsigned char *)&s6->sin6_addr;
            if (b[0] == 0xff) continue; /* multicast */
            /* Skip loopback ::1 */
            if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[15] == 1) continue;
            scope = (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) ? 1 /* link-local */ : 2;
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  [addr] %s%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x  (%s)\n",
                         "", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                         b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
                         scope == 1 ? "link-local" : "global/ULA");
            count++;
        }
    }
    KERNEL32$VirtualFree(addrs, 0, MEM_RELEASE);
    return count;
}

static void rstr(const char *label, const char *key, const char *value)
{
    char b[1024];
    if (bof_reg_str(HKEY_LOCAL_MACHINE, key, value, b, sizeof(b)) == 0 && b[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %s\n", label, b);
}

static void rdw(const char *label, const char *key, const char *value,
                int *present, DWORD *out)
{
    DWORD d;
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, key, value, &d) == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %lu\n", label, (unsigned long)d);
        if (present) *present = 1;
        if (out) *out = d;
    }
}

void go(char *args, int alen)
{
    int v6, llmnr_present = 0;
    DWORD disabled = 0, multicast = 1;
    char proxy[1024] = "", autoconfig[1024] = "";
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ mitm6 viability ================\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[IPv6]\n");
    v6 = ipv6_addresses();
    if (v6 <= 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  no active non-loopback IPv6 address\n");

    rdw("DisabledComponents", TCPIP6, "DisabledComponents", NULL, &disabled);
    if (disabled == 0xff || (disabled & 0x01))
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [!] IPv6 is disabled or limited by DisabledComponents=0x%lx\n",
                     (unsigned long)disabled);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[LLMNR / NBT-NS]\n");
    rdw("EnableMulticast (policy)", DNS_POLICY, "EnableMulticast",
        &llmnr_present, &multicast);
    rdw("EnableMulticast (cache)", DNSCACHE, "EnableMulticast",
        &llmnr_present, &multicast);
    if (llmnr_present && multicast == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  LLMNR is disabled by policy\n");
    else
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  LLMNR appears enabled (multicast name resolution)\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[WPAD / proxy]\n");
    bof_reg_str(HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                "AutoConfigURL", autoconfig, sizeof(autoconfig));
    bof_reg_str(HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                "ProxyServer", proxy, sizeof(proxy));
    if (autoconfig[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %s\n", "AutoConfigURL", autoconfig);
    if (proxy[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %s\n", "ProxyServer", proxy);
    if (!autoconfig[0] && !proxy[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  no explicit proxy / PAC configured\n");

    rstr("hostname", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
         "ComputerName");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[assessment]\n");
    if (v6 > 0 && !(disabled & 0x01))
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [!] IPv6 is active: a rogue DHCPv6/RA server can become "
                     "the DNS server for this host\n");
    else
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  IPv6 looks unavailable/disabled; mitm6 is less likely\n");
    if (!llmnr_present || multicast != 0)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  LLMNR/NBT-NS is available for classic spoofing too\n");
}
