/*
 * bof-shimdb
 *
 * Application Compatibility shim inventory, the persistence surface that is
 * easy to overlook because it lives in the registry rather than in Run keys:
 *
 *   HKLM\...\AppCompatFlags\InstalledSDB\<guid>
 *       registered shim databases (DatabasePath, description, install time)
 *   HKLM\...\AppCompatFlags\Custom\<exe>
 *       per-application custom databases
 *   HKLM\...\AppCompatFlags\Layers
 *   HKCU\...\AppCompatFlags\Layers
 *       per-executable shim layers, e.g. "~ RUNASADMIN"
 *   %SystemRoot%\AppPatch\*.sdb
 *       the actual shim database files
 *
 * A shim database can be installed with sdbinst from any path, and a layer can
 * redirect, inject into or lie about the target executable.  User-hive layers
 * and layers on binaries in user-writable directories are flagged.
 *
 * The .sdb binary format itself is not parsed; this maps the installed
 * surface.  bof-syscachehive covers the AppCompatCache (ShimCache).
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "hivehelp.h"

#define APPC_FLAGS "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags"

static int is_user_writable(const char *path)
{
    char low[1024];
    int i;
    bof_strncpy(low, path, sizeof(low));
    for (i = 0; low[i]; i++)
        if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    return bof_strstr(low, "\\temp\\") != NULL ||
           bof_strstr(low, "\\appdata\\") != NULL ||
           bof_strstr(low, "\\users\\public\\") != NULL ||
           bof_strstr(low, "\\programdata\\") != NULL ||
           bof_strstr(low, "\\downloads\\") != NULL ||
           bof_strstr(low, "\\$recycle.bin\\") != NULL;
}

static int interesting_shim(const char *value)
{
    static const char *tokens[] = {
        "redirectexe", "injectdll", "disableNX", "disableseh",
        "fakedatetime", "custom", "runasadmin", "runasinvoker",
        "elevatecreateprocess", "forceadmin", "layer", "win7rtm",
        "win8rtm", "win81rtm", "win10rtm", "nt4sp5", "256colordept",
        NULL
    };
    char low[1024];
    int i;
    bof_strncpy(low, value, sizeof(low));
    for (i = 0; low[i]; i++)
        if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    for (i = 0; tokens[i]; i++)
        if (bof_strstr(low, tokens[i])) return 1;
    return 0;
}

static void dump_subkeys(HKEY root, const char *path, const char *label,
                         int max, int recurse)
{
    HKEY key = NULL;
    DWORD index = 0, count = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) {
        BeaconPrintf(CALLBACK_OUTPUT, "[%s] <not present> (rc=%ld)\n",
                     label, (long)rc);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s] %s\n", label, path);
    for (;;) {
        char name[512];
        DWORD nlen = sizeof(name);
        HKEY sub = NULL;

        rc = ADVAPI32$RegEnumKeyExA(key, index++, name, &nlen, NULL, NULL,
                                    NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (count >= (DWORD)max) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... subkey limit reached\n");
            break;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "  [%s]\n", name);
        if (ADVAPI32$RegOpenKeyExA(key, name, 0, KEY_READ | 0x0100, &sub)
            == ERROR_SUCCESS) {
            int nv = bof_hive_dump_key(sub, 32);
            if (!nv)
                BeaconPrintf(CALLBACK_OUTPUT, "    (no values)\n");
            if (recurse) {
                DWORD si = 0;
                for (;;) {
                    char sname[512];
                    DWORD slen = sizeof(sname);
                    HKEY ss = NULL;
                    LONG src = ADVAPI32$RegEnumKeyExA(sub, si++, sname, &slen,
                                                      NULL, NULL, NULL, NULL);
                    if (src != ERROR_SUCCESS) break;
                    BeaconPrintf(CALLBACK_OUTPUT, "      [%s\\%s]\n",
                                 name, sname);
                    if (ADVAPI32$RegOpenKeyExA(sub, sname, 0,
                                               KEY_READ | 0x0100, &ss)
                        == ERROR_SUCCESS) {
                        bof_hive_dump_key(ss, 16);
                        ADVAPI32$RegCloseKey(ss);
                    }
                }
            }
            ADVAPI32$RegCloseKey(sub);
        }
        count++;
    }
    ADVAPI32$RegCloseKey(key);
}

static void dump_layers(HKEY root, const char *hive, const char *path)
{
    HKEY key = NULL;
    DWORD index = 0;
    int count = 0, flagged = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) {
        BeaconPrintf(CALLBACK_OUTPUT, "\n[%s Layers] <not present> (rc=%ld)\n",
                     hive, (long)rc);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s Layers] %s\n", hive, path);
    for (;;) {
        char name[1024], data[1024];
        DWORD nlen = sizeof(name), type = 0, size = sizeof(data);
        int suspicious = 0;

        rc = ADVAPI32$RegEnumValueA(key, index++, name, &nlen, NULL, &type,
                                    (BYTE *)data, &size);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
        data[sizeof(data) - 1] = 0;
        BeaconPrintf(CALLBACK_OUTPUT, "  %s\n", name[0] ? name : "(default)");
        BeaconPrintf(CALLBACK_OUTPUT, "      shim  : %s\n", data);

        if (bof_stricmp(hive, "HKCU") == 0) suspicious = 1;
        if (is_user_writable(name)) suspicious = 1;
        if (interesting_shim(data)) suspicious = 1;
        if (KERNEL32$GetFileAttributesA(name) == 0xffffffffu) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "      [!] target does not exist (ghost layer)\n");
            suspicious = 1;
        }
        if (suspicious) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "      [!] review: user-writable, high-impact shim, "
                         "or non-system target\n");
            flagged++;
        }
        count++;
        if (count >= 512) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... value limit reached\n");
            break;
        }
    }
    ADVAPI32$RegCloseKey(key);
    if (!count)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no layers)\n");
    else
        BeaconPrintf(CALLBACK_OUTPUT, "  %d layer(s), %d flagged\n",
                     count, flagged);
}

static void scan_sdb_files(void)
{
    char dir[MAX_PATH], pattern[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int n = 0;

    if (!KERNEL32$ExpandEnvironmentStringsA("%SystemRoot%\\AppPatch",
                                            dir, sizeof(dir))) {
        bof_error_win32("ExpandEnvironmentStrings", KERNEL32$GetLastError(),
                        "%SystemRoot% could not be expanded");
        return;
    }
    bof_snprintf(pattern, sizeof(pattern), "%s\\*.sdb", dir);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[AppPatch shim database files] %s\n", dir);
    h = KERNEL32$FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        bof_error_win32("FindFirstFileA(AppPatch\\*.sdb)",
                        KERNEL32$GetLastError(),
                        "no .sdb files could be listed");
        return;
    }
    do {
        char when[32];
        unsigned long long ft = ((unsigned long long)fd.ftLastWriteTime.dwHighDateTime << 32) |
                                fd.ftLastWriteTime.dwLowDateTime;
        unsigned long long sz = ((unsigned long long)fd.nFileSizeHigh << 32) |
                                fd.nFileSizeLow;
        bof_ft_str(ft, when, sizeof(when));
        BeaconPrintf(CALLBACK_OUTPUT, "  %-40s %10llu bytes  %s UTC\n",
                     fd.cFileName, sz, when);
        n++;
    } while (KERNEL32$FindNextFileA(h, &fd) && n < 200);
    KERNEL32$FindClose(h);
    BeaconPrintf(CALLBACK_OUTPUT, "  %d file(s)\n", n);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  [*] a .sdb in a temporary or user-writable directory is "
                 "the classic sdbinst-only-persistence signal\n");
}

void go(char *args, int alen)
{
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ shim database inventory ================\n");

    dump_subkeys(HKEY_LOCAL_MACHINE,
                 APPC_FLAGS "\\InstalledSDB", "InstalledSDB (HKLM)",
                 128, 0);
    dump_subkeys(HKEY_LOCAL_MACHINE,
                 APPC_FLAGS "\\Custom", "Custom shim databases (HKLM)",
                 128, 1);
    dump_subkeys(HKEY_LOCAL_MACHINE,
                 APPC_FLAGS "\\CustomSDB", "CustomSDB (HKLM)",
                 128, 1);

    dump_layers(HKEY_LOCAL_MACHINE, "HKLM", APPC_FLAGS "\\Layers");
    dump_layers(HKEY_CURRENT_USER, "HKCU", APPC_FLAGS "\\Layers");

    scan_sdb_files();

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] shims apply to the named executable at every launch; "
                 "they are not covered by Autoruns' default view\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] this maps the installed surface, not the .sdb binary "
                 "contents\n");
}
