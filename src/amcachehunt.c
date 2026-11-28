/*
 * bof-amcachehunt [hive-path] [filter] [max]
 *
 * Amcache.hve inventory: installed programs, executed/observed binaries,
 * drivers and devices, with SHA1 hashes and link timestamps where present.
 *
 * The hive is not normally loaded by Windows, so it is opened with
 * RegLoadAppKeyA (no admin required when the file is readable) and unloaded
 * when the handle is closed.  A copy is made in %TEMP% when the original is
 * locked or the hive must be mounted with SeRestorePrivilege.
 *
 * Layouts covered:
 *   Root\File\<volume-guid>\<entry>     Windows 10/11 file inventory
 *   Root\Programs\<entry>               Windows 7/8 program inventory
 *   Root\InventoryApplication*          program/driver/device inventory
 *
 * filter is a case-insensitive substring matched against path/name/SHA1;
 * max defaults to 100 entries per section.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "hivehelp.h"

static const char *preferred[] = {
    "FullPath", "LowerCaseLongPath", "Name", "FileId", "ProgramId",
    "SHA1", "LinkDate", "Size", "Version", "ProductName", "ProductVersion",
    "Publisher", "BinFileVersion", "BinaryType", "IsOsComponent",
    "CompileTime", "LastModified", "CreatedTimestamp", "InstallDate",
    NULL
};

static int ci_contains(const char *hay, const char *needle)
{
    int i, j;
    if (!needle || !needle[0]) return 1;
    for (i = 0; hay && hay[i]; i++) {
        for (j = 0; needle[j]; j++) {
            char a = hay[i + j], b = needle[j];
            if (!a) return 0;
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
        }
        if (!needle[j]) return 1;
    }
    return 0;
}

static int is_preferred(const char *name)
{
    int i;
    for (i = 0; preferred[i]; i++)
        if (bof_stricmp(name, preferred[i]) == 0) return 1;
    return 0;
}

static unsigned long long digits_u64(const char *s)
{
    unsigned long long v = 0;
    if (!s) return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (unsigned)(*s - '0');
        s++;
    }
    return v;
}

static void print_entry_value(HKEY key, const char *name)
{
    BYTE data[4096];
    DWORD type = 0, size = 0;

    if (bof_hive_value(key, name, &type, data, sizeof(data), &size) != 0)
        return;
    if ((bof_stricmp(name, "LinkDate") == 0 ||
         bof_stricmp(name, "CompileTime") == 0 ||
         bof_stricmp(name, "LastModified") == 0 ||
         bof_stricmp(name, "CreatedTimestamp") == 0 ||
         bof_stricmp(name, "InstallDate") == 0) &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && size > 12) {
        char s[64];
        DWORD n = size < sizeof(s) - 1 ? size : sizeof(s) - 1;
        bof_memcpy(s, data, n);
        s[n] = 0;
        if (s[0] >= '0' && s[0] <= '9') {
            unsigned long long ft = digits_u64(s);
            if (ft > 100000000000000ULL) {
                char when[32];
                bof_ft_str(ft, when, sizeof(when));
                BeaconPrintf(CALLBACK_OUTPUT,
                             "    %-24s : %s UTC (%s)\n", name, when, s);
                return;
            }
        }
    }
    bof_hive_print_value(name, type, data, size);
}

static int entry_matches(HKEY key, const char *filter)
{
    static const char *fields[] = {
        "FullPath", "LowerCaseLongPath", "Name", "FileId", "ProgramId",
        "SHA1", "ProductName", "Publisher", NULL
    };
    int i;

    if (!filter || !filter[0]) return 1;
    for (i = 0; fields[i]; i++) {
        BYTE data[2048];
        DWORD type = 0, size = 0;
        char s[1024];
        if (bof_hive_value(key, fields[i], &type, data, sizeof(data), &size))
            continue;
        if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
            DWORD n = size < sizeof(s) - 1 ? size : sizeof(s) - 1;
            bof_memcpy(s, data, n);
            s[n] = 0;
        } else if (type == REG_BINARY && size <= 32) {
            DWORD k;
            for (k = 0; k < size && k * 2 < sizeof(s) - 2; k++)
                bof_hex(data[k], 2, s + k * 2);
            s[size * 2] = 0;
        } else {
            continue;
        }
        if (ci_contains(s, filter)) return 1;
    }
    return 0;
}

static void dump_entry(HKEY key, const char *label, const char *full)
{
    int i, extra = 0;
    DWORD index = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s] %s\n", label, full);
    for (i = 0; preferred[i]; i++)
        print_entry_value(key, preferred[i]);

    /* Anything not in the preferred list, bounded. */
    for (;;) {
        char name[512];
        DWORD nlen = sizeof(name);
        LONG rc = ADVAPI32$RegEnumValueA(key, index++, name, &nlen, NULL,
                                         NULL, NULL, NULL);
        if (rc != ERROR_SUCCESS) break;
        if (is_preferred(name)) continue;
        if (extra >= 12) {
            BeaconPrintf(CALLBACK_OUTPUT, "    ... more values omitted\n");
            break;
        }
        print_entry_value(key, name);
        extra++;
    }
}

static int walk(HKEY parent, const char *prefix, int depth, const char *label,
                const char *filter, int max, int *shown)
{
    DWORD index = 0;
    int entries = 0;
    LONG rc;

    for (;;) {
        char name[512];
        DWORD nlen = sizeof(name);
        HKEY sub = NULL;

        rc = ADVAPI32$RegEnumKeyExA(parent, index++, name, &nlen, NULL, NULL,
                                    NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (ADVAPI32$RegOpenKeyExA(parent, name, 0, KEY_READ | 0x0100, &sub)
            != ERROR_SUCCESS)
            continue;

        if (depth > 0) {
            char nested[768];
            bof_snprintf(nested, sizeof(nested), "%s\\%s", prefix, name);
            entries += walk(sub, nested, depth - 1, label, filter, max, shown);
        } else {
            char full[1024];
            bof_snprintf(full, sizeof(full), "%s\\%s", prefix, name);
            if (*shown < max && entry_matches(sub, filter)) {
                dump_entry(sub, label, full);
                (*shown)++;
            }
            entries++;
        }
        ADVAPI32$RegCloseKey(sub);
    }
    return entries;
}

static HKEY open_first(HKEY root, const char *a, const char *b)
{
    HKEY k = NULL;
    if (ADVAPI32$RegOpenKeyExA(root, a, 0, KEY_READ | 0x0100, &k)
        == ERROR_SUCCESS)
        return k;
    if (b && ADVAPI32$RegOpenKeyExA(root, b, 0, KEY_READ | 0x0100, &k)
        == ERROR_SUCCESS)
        return k;
    return NULL;
}

static void section(HKEY root, const char *path, const char *display,
                    const char *label, int depth, const char *filter,
                    int max, int *shown)
{
    HKEY key = open_first(root, path, NULL);
    int n;

    if (!key) {
        BeaconPrintf(CALLBACK_OUTPUT, "\n[%s] <not present>\n", label);
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s] %s\n", label, display);
    n = walk(key, display, depth, label, filter, max, shown);
    ADVAPI32$RegCloseKey(key);
    BeaconPrintf(CALLBACK_OUTPUT, "  %d entr%s under this key\n",
                 n, n == 1 ? "y" : "ies");
}

void go(char *args, int alen)
{
    datap parser;
    char *path = NULL, *filter = "";
    int plen = 0, flen = 0, max = 100, shown = 0;
    char defaultpath[MAX_PATH];
    bof_hive_handle hive;
    HKEY root = NULL;
    int ownroot = 0;

    if (args && alen > 0) {
        BeaconDataParse(&parser, args, alen);
        path = BeaconDataExtract(&parser, &plen);
        filter = BeaconDataExtract(&parser, &flen);
        max = BeaconDataInt(&parser);
        if (!filter) filter = "";
        if (max <= 0 || max > 2000) max = 100;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ Amcache inventory ================\n");

    if (!path || !path[0]) {
        if (!KERNEL32$ExpandEnvironmentStringsA(
                "%SystemRoot%\\AppCompat\\Programs\\Amcache.hve",
                defaultpath, sizeof(defaultpath))) {
            bof_error_win32("ExpandEnvironmentStrings", KERNEL32$GetLastError(),
                            "%SystemRoot% could not be expanded");
            return;
        }
        path = defaultpath;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] hive  : %s\n", path);
    if (filter[0])
        BeaconPrintf(CALLBACK_OUTPUT, "[*] filter: %s\n", filter);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] max   : %d entries per section\n", max);

    if (bof_hive_open(path, &hive, 0) != 0) return;

    root = open_first(hive.key, "Root", NULL);
    if (root) {
        ownroot = 1;
    } else {
        root = hive.key;
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] no Root key; reading the hive root directly\n");
    }

    section(root, "File", "Root\\File", "Amcache file entries", 1,
            filter, max, &shown);
    section(root, "Programs", "Root\\Programs", "Amcache programs", 0,
            filter, max, &shown);
    section(root, "InventoryApplicationFile", "Root\\InventoryApplicationFile",
            "InventoryApplicationFile", 0, filter, max, &shown);
    section(root, "InventoryApplication", "Root\\InventoryApplication",
            "InventoryApplication", 0, filter, max, &shown);
    section(root, "InventoryDriverBinary", "Root\\InventoryDriverBinary",
            "InventoryDriverBinary", 0, filter, max, &shown);
    section(root, "InventoryDeviceContainer", "Root\\InventoryDeviceContainer",
            "InventoryDeviceContainer", 0, filter, max, &shown);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d matching entr%s printed; entries not matching the "
                 "filter were skipped\n",
                 shown, shown == 1 ? "y" : "ies");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Amcache is historical: it can list binaries that no "
                 "longer exist, and is not proof of execution\n");

    if (ownroot) ADVAPI32$RegCloseKey(root);
    bof_hive_close(&hive);
}
