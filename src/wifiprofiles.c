/*
 * bof-wifiprofiles
 *
 * Historically connected wireless networks, no admin required:
 *   - HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles
 *     (ProfileName / Description / Category / DateCreated /
 *      DateLastConnected), which is where Windows keeps networks the host
 *     has seen even when they are not currently in range
 *   - the live WLAN profile list per interface through the WLAN API
 *
 * This complements bof-wifi, which only shows the current connection and
 * visible BSSIDs.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define NETLIST_KEY \
    "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles"

static void systime_str(const BYTE *data, DWORD size, char *out, int outsz)
{
    const SYSTEMTIME *st = (const SYSTEMTIME *)data;
    out[0] = 0;
    if (size < sizeof(SYSTEMTIME)) {
        bof_strncpy(out, "-", outsz);
        return;
    }
    bof_snprintf(out, outsz, "%04u-%02u-%02u %02u:%02u:%02u",
                 (unsigned)st->wYear, (unsigned)st->wMonth,
                 (unsigned)st->wDay, (unsigned)st->wHour,
                 (unsigned)st->wMinute, (unsigned)st->wSecond);
}

static void read_str(HKEY key, const char *name, char *out, int outsz)
{
    DWORD type = 0, size = (DWORD)outsz;
    out[0] = 0;
    if (ADVAPI32$RegQueryValueExA(key, name, NULL, &type, (BYTE *)out, &size)
        != ERROR_SUCCESS)
        out[0] = 0;
    else
        out[outsz - 1] = 0;
}

static const char *category_name(DWORD c)
{
    switch (c) {
    case 0: return "public";
    case 1: return "private";
    case 2: return "domain";
    }
    return "?";
}

static int networklist_profiles(void)
{
    HKEY root = NULL;
    DWORD index = 0, count = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, NETLIST_KEY, 0,
                                KEY_READ | 0x0100, &root);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("RegOpenKeyEx(NetworkList)", (DWORD)rc,
                        "the network profile store is unavailable");
        bof_error_context("key", NETLIST_KEY);
        return -1;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[historical networks] HKLM\\%s\n", NETLIST_KEY);
    for (;;) {
        char guid[128];
        DWORD glen = sizeof(guid);
        HKEY key = NULL;
        char profile[256], desc[256], created[32], last[32];
        DWORD cat = 0xffffffff, managed = 0;
        BYTE buf[64];
        DWORD type = 0, size;

        rc = ADVAPI32$RegEnumKeyExA(root, index++, guid, &glen, NULL, NULL,
                                    NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (ADVAPI32$RegOpenKeyExA(root, guid, 0, KEY_READ | 0x0100, &key)
            != ERROR_SUCCESS)
            continue;

        read_str(key, "ProfileName", profile, sizeof(profile));
        read_str(key, "Description", desc, sizeof(desc));

        size = sizeof(DWORD);
        if (ADVAPI32$RegQueryValueExA(key, "Category", NULL, &type,
                                      (BYTE *)&cat, &size) != ERROR_SUCCESS)
            cat = 0xffffffff;
        size = sizeof(DWORD);
        if (ADVAPI32$RegQueryValueExA(key, "Managed", NULL, &type,
                                      (BYTE *)&managed, &size) != ERROR_SUCCESS)
            managed = 0;

        size = sizeof(buf);
        if (ADVAPI32$RegQueryValueExA(key, "DateCreated", NULL, &type,
                                      buf, &size) != ERROR_SUCCESS)
            size = 0;
        systime_str(buf, size, created, sizeof(created));
        size = sizeof(buf);
        if (ADVAPI32$RegQueryValueExA(key, "DateLastConnected", NULL, &type,
                                      buf, &size) != ERROR_SUCCESS)
            size = 0;
        systime_str(buf, size, last, sizeof(last));

        BeaconPrintf(CALLBACK_OUTPUT, "  %-32s ssid=%-24s %-8s managed=%lu\n",
                     profile[0] ? profile : "(unnamed)",
                     desc[0] ? desc : "-",
                     category_name(cat), (unsigned long)managed);
        BeaconPrintf(CALLBACK_OUTPUT, "      created=%s  last=%s  guid=%s\n",
                     created[0] ? created : "-", last[0] ? last : "-", guid);
        ADVAPI32$RegCloseKey(key);
        count++;
    }
    ADVAPI32$RegCloseKey(root);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %lu network profile(s)\n\n",
                 (unsigned long)count);
    return (int)count;
}

static void wlan_profiles(void)
{
    HANDLE h = NULL;
    DWORD negotiated = 0, rc;
    PWLAN_INTERFACE_INFO_LIST list = NULL;
    DWORD i;

    rc = WLANAPI$WlanOpenHandle(2, NULL, &negotiated, &h);
    if (rc != ERROR_SUCCESS || !h) {
        bof_error_win32("WlanOpenHandle", (DWORD)rc,
                        "the WLAN AutoConfig service may be stopped");
        return;
    }
    rc = WLANAPI$WlanEnumInterfaces(h, NULL, &list);
    if (rc != ERROR_SUCCESS || !list) {
        bof_error_win32("WlanEnumInterfaces", (DWORD)rc,
                        "no wireless interface is present");
        WLANAPI$WlanCloseHandle(h, NULL);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[WLAN API profiles]\n");
    for (i = 0; i < list->dwNumberOfItems; i++) {
        PWLAN_INTERFACE_INFO ii = &list->InterfaceInfo[i];
        char name[256];
        PWLAN_PROFILE_INFO_LIST prof = NULL;
        DWORD p;

        bof_w2a(ii->strInterfaceDescription, name, sizeof(name));
        BeaconPrintf(CALLBACK_OUTPUT, "  interface: %s  %s\n",
                     name[0] ? name : "(unnamed)",
                     ii->isState == wlan_interface_state_connected
                         ? "connected" : "not connected");
        rc = WLANAPI$WlanGetProfileList(h, &ii->InterfaceGuid, NULL, &prof);
        if (rc != ERROR_SUCCESS || !prof) {
            BeaconPrintf(CALLBACK_OUTPUT, "    <profile list unavailable: %lu>\n",
                         (unsigned long)rc);
            continue;
        }
        for (p = 0; p < prof->dwNumberOfItems; p++) {
            PWLAN_PROFILE_INFO pi = &prof->ProfileInfo[p];
            char pname[256];
            bof_w2a(pi->strProfileName, pname, sizeof(pname));
            BeaconPrintf(CALLBACK_OUTPUT, "    %-32s %s\n",
                         pname[0] ? pname : "(unnamed)",
                         (pi->dwFlags & WLAN_PROFILE_GROUP_POLICY)
                             ? "[group-policy]" : "");
        }
        WLANAPI$WlanFreeMemory(prof);
    }
    WLANAPI$WlanFreeMemory(list);
    WLANAPI$WlanCloseHandle(h, NULL);
}

void go(char *args, int alen)
{
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ wireless profiles ================\n");
    networklist_profiles();
    wlan_profiles();
}
