/*
 * bof-installedapps [filter] [max]
 *
 * Enumerate installed applications from the Uninstall registry keys in the
 * 64-bit and 32-bit views, plus HKCU.  This avoids WMI (and its telemetry)
 * while still covering MSI, NSIS, Inno and vendor installers that write the
 * standard Uninstall key.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#ifndef KEY_WOW64_32KEY
#define KEY_WOW64_32KEY 0x0200
#endif

static int ci_contains(const char *hay, const char *needle)
{
    int n, i, j;
    if (!needle || !needle[0]) return 1;
    if (!hay) return 0;
    n = bof_strlen(needle);
    for (i = 0; hay[i]; i++) {
        for (j = 0; j < n; j++) {
            char a = hay[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (!a || a != b) break;
        }
        if (j == n) return 1;
    }
    return 0;
}

static int reg_str(HKEY key, const char *name, char *out, int outsz)
{
    DWORD type = 0, size = (DWORD)outsz;
    out[0] = 0;
    if (ADVAPI32$RegQueryValueExA(key, name, NULL, &type, (BYTE *)out, &size)
        != ERROR_SUCCESS)
        return -1;
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        out[0] = 0;
        return -1;
    }
    out[outsz - 1] = 0;
    return 0;
}

static int reg_dword(HKEY key, const char *name, DWORD *out)
{
    DWORD type = 0, size = sizeof(DWORD);
    if (ADVAPI32$RegQueryValueExA(key, name, NULL, &type, (BYTE *)out, &size)
        != ERROR_SUCCESS)
        return -1;
    return (type == REG_DWORD && size >= 4) ? 0 : -1;
}

static void enum_root(HKEY root, const char *subkey, REGSAM view,
                      const char *filter, int max, int *shown)
{
    HKEY h = NULL;
    DWORD index = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(root, subkey, 0, KEY_READ | view, &h);
    if (rc != ERROR_SUCCESS) return;

    for (;;) {
        char name[512];
        DWORD nlen = sizeof(name);
        HKEY app = NULL;
        char display[512], version[128], publisher[256], location[512], uninstall[1024];
        DWORD system_component = 0;

        rc = ADVAPI32$RegEnumKeyExA(h, index++, name, &nlen, NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        if (*shown >= max) break;

        if (ADVAPI32$RegOpenKeyExA(h, name, 0, KEY_READ | view, &app) != ERROR_SUCCESS)
            continue;
        if (reg_str(app, "DisplayName", display, sizeof(display)) != 0) {
            ADVAPI32$RegCloseKey(app);
            continue;
        }
        if (!display[0]) {
            ADVAPI32$RegCloseKey(app);
            continue;
        }
        if (reg_dword(app, "SystemComponent", &system_component) == 0 &&
            system_component == 1) {
            ADVAPI32$RegCloseKey(app);
            continue;
        }

        version[0] = publisher[0] = location[0] = uninstall[0] = 0;
        reg_str(app, "DisplayVersion", version, sizeof(version));
        reg_str(app, "Publisher", publisher, sizeof(publisher));
        reg_str(app, "InstallLocation", location, sizeof(location));
        reg_str(app, "UninstallString", uninstall, sizeof(uninstall));

        if (ci_contains(display, filter) || ci_contains(publisher, filter)) {
            BeaconPrintf(CALLBACK_OUTPUT, "%-48s %-16s\n", display,
                         version[0] ? version : "-");
            if (publisher[0])
                BeaconPrintf(CALLBACK_OUTPUT, "    publisher : %s\n", publisher);
            if (location[0])
                BeaconPrintf(CALLBACK_OUTPUT, "    location  : %s\n", location);
            if (uninstall[0])
                BeaconPrintf(CALLBACK_OUTPUT, "    uninstall : %s\n", uninstall);
            (*shown)++;
        }
        ADVAPI32$RegCloseKey(app);
    }
    ADVAPI32$RegCloseKey(h);
}

void go(char *args, int alen)
{
    datap parser;
    char *filter = "", *mp = "";
    int flen = 0, mlen = 0, max = 400, shown = 0;
    const char *uninstall = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    const char *wow = "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

    BeaconDataParse(&parser, args, alen);
    filter = BeaconDataExtract(&parser, &flen);
    mp = BeaconDataExtract(&parser, &mlen);
    if (!filter) filter = "";
    if (mp && mp[0]) max = bof_atoi(mp);
    if (max <= 0 || max > 5000) max = 400;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ installed applications ================\n");
    if (filter[0])
        BeaconPrintf(CALLBACK_OUTPUT, "[*] filter: %s\n", filter);

    enum_root(HKEY_LOCAL_MACHINE, uninstall, KEY_WOW64_64KEY, filter, max, &shown);
    enum_root(HKEY_LOCAL_MACHINE, wow, KEY_WOW64_32KEY, filter, max, &shown);
    enum_root(HKEY_CURRENT_USER, uninstall, KEY_WOW64_64KEY, filter, max, &shown);
    enum_root(HKEY_CURRENT_USER, wow, KEY_WOW64_32KEY, filter, max, &shown);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d application(s) shown\n", shown);
}
