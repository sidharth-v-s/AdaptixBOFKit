/*
 * bof-dnscache
 *
 * DNS client posture: resolver cache count plus the Dnscache registry
 * parameters (DoH enable/template/server, cache TTLs) and DNS client policy.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static void dump_subkeys(const char *base, int max)
{
    HKEY key = NULL;
    DWORD index = 0, n = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, base, 0,
                                KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) return;
    for (;;) {
        char name[256], path[768];
        DWORD nlen = sizeof(name);
        rc = ADVAPI32$RegEnumKeyExA(key, index++, name, &nlen, NULL, NULL,
                                    NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (n >= (DWORD)max) break;
        bof_snprintf(path, sizeof(path), "%s\\%s", base, name);
        bof_reg_dump_values(HKEY_LOCAL_MACHINE, path, 32);
        n++;
    }
    ADVAPI32$RegCloseKey(key);
}

void go(char *args, int alen)
{
    PDNS_CACHE_ENTRY e = NULL;
    DNS_STATUS st;
    int count = 0;

    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ DNS client posture ================\n");

    st = DNSAPI$DnsGetCacheDataTable(&e);
    if (st == 0 && e) {
        PDNS_CACHE_ENTRY p;
        for (p = e; p; p = p->pNext) count++;
        BeaconPrintf(CALLBACK_OUTPUT, "[cache] %d entr%s\n\n",
                     count, count == 1 ? "y" : "ies");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "[cache] empty or unavailable (status %lu)\n\n",
                     (unsigned long)st);
    }

    bof_reg_dump_values(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters", 64);
    BeaconPrintf(CALLBACK_OUTPUT, "[Dnscache interface-specific parameters]\n");
    dump_subkeys("SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters", 16);

    bof_reg_dump_values(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", 64);

    BeaconPrintf(CALLBACK_OUTPUT, "[DoH well-known servers]\n");
    dump_subkeys("SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DohWellKnownServers", 16);
}
