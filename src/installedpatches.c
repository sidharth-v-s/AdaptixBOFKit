/*
 * bof-installedpatches [filter]
 *
 * Read installed hotfixes from the CBS package store, the legacy HotFix key
 * and the Uninstall keys.  This is registry-only: no WMI, no wmic.exe.
 *
 * The optional filter is a case-insensitive substring on the KB number.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define MAX_KB 512

static char g_kb[MAX_KB][16];
static int  g_kbcount;

static int ci_contains(const char *hay, const char *needle)
{
    int n, i;
    if (!needle[0]) return 1;
    n = bof_strlen(needle);
    for (i = 0; hay[i]; i++) {
        int j;
        for (j = 0; j < n; j++) {
            char a = hay[i + j], b = needle[j];
            if (!a) return 0;
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
        }
        if (j == n) return 1;
    }
    return 0;
}

static int kb_known(const char *kb)
{
    int i;
    for (i = 0; i < g_kbcount; i++)
        if (bof_stricmp(g_kb[i], kb) == 0) return 1;
    return 0;
}

static void add_kb(const char *kb)
{
    if (g_kbcount >= MAX_KB || !kb[0]) return;
    if (kb_known(kb)) return;
    bof_strncpy(g_kb[g_kbcount], kb, sizeof(g_kb[0]));
    g_kbcount++;
}

/* Find the first KBxxxxxxx token in a string. */
static int extract_kb(const char *s, char *out, int outsz)
{
    const char *p = s;
    int i;

    out[0] = 0;
    while (p && *p) {
        if ((p[0] == 'K' || p[0] == 'k') && (p[1] == 'B' || p[1] == 'b')) {
            const char *q = p + 2;
            int n = 0;
            while (*q >= '0' && *q <= '9' && n < 8) { q++; n++; }
            if (n >= 4 && n + 3 < outsz) {
                out[0] = 'K';
                out[1] = 'B';
                for (i = 0; i < n; i++) out[2 + i] = p[2 + i];
                out[2 + n] = 0;
                return 0;
            }
        }
        p++;
    }
    return -1;
}

static void scan_key_names(HKEY root, const char *path)
{
    HKEY h;
    DWORD i;
    char name[512];

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ, &h) != ERROR_SUCCESS)
        return;
    for (i = 0; ; i++) {
        DWORD nlen = sizeof(name);
        LONG rc = ADVAPI32$RegEnumKeyExA(h, i, name, &nlen, NULL, NULL, NULL, NULL);
        char kb[16];
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (extract_kb(name, kb, sizeof(kb)) == 0) add_kb(kb);
    }
    ADVAPI32$RegCloseKey(h);
}

static void scan_uninstall(HKEY root, const char *path)
{
    HKEY h;
    DWORD i;
    char sub[512];

    if (ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_READ, &h) != ERROR_SUCCESS)
        return;
    for (i = 0; ; i++) {
        DWORD slen = sizeof(sub);
        HKEY app;
        char disp[512];
        DWORD dlen = sizeof(disp), type = 0;
        LONG rc = ADVAPI32$RegEnumKeyExA(h, i, sub, &slen, NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (ADVAPI32$RegOpenKeyExA(h, sub, 0, KEY_READ, &app) != ERROR_SUCCESS)
            continue;
        if (ADVAPI32$RegQueryValueExA(app, "DisplayName", NULL, &type,
                                      (LPBYTE)disp, &dlen) == ERROR_SUCCESS &&
            type == REG_SZ) {
            char kb[16];
            if (extract_kb(disp, kb, sizeof(kb)) == 0) add_kb(kb);
        }
        ADVAPI32$RegCloseKey(app);
    }
    ADVAPI32$RegCloseKey(h);
}

static void print_os_version(void)
{
    HKEY h;
    char product[256] = "", build[64] = "", ubr[32] = "", release[64] = "";
    DWORD len, type;

    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ,
            &h) != ERROR_SUCCESS) {
        bof_error_win32("RegOpenKeyEx(CurrentVersion)",
                        KERNEL32$GetLastError(),
                        "cannot read the Windows version");
        return;
    }
    len = sizeof(product);
    ADVAPI32$RegQueryValueExA(h, "ProductName", NULL, &type, (LPBYTE)product, &len);
    len = sizeof(build);
    ADVAPI32$RegQueryValueExA(h, "CurrentBuild", NULL, &type, (LPBYTE)build, &len);
    len = sizeof(ubr);
    ADVAPI32$RegQueryValueExA(h, "UBR", NULL, &type, (LPBYTE)ubr, &len);
    len = sizeof(release);
    ADVAPI32$RegQueryValueExA(h, "DisplayVersion", NULL, &type, (LPBYTE)release, &len);
    ADVAPI32$RegCloseKey(h);

    BeaconPrintf(CALLBACK_OUTPUT, "OS      : %s\n", product[0] ? product : "?");
    BeaconPrintf(CALLBACK_OUTPUT, "Version : %s build %s.%s\n",
                 release[0] ? release : "?", build[0] ? build : "?",
                 ubr[0] ? ubr : "?");
}

void go(char *args, int alen)
{
    datap parser;
    char *filter = "";
    int flen = 0, i, shown = 0;

    BeaconDataParse(&parser, args, alen);
    filter = BeaconDataExtract(&parser, &flen);
    if (!filter) filter = "";

    BeaconPrintf(CALLBACK_OUTPUT, "================ Installed patches ================\n");
    print_os_version();

    scan_key_names(HKEY_LOCAL_MACHINE,
                   "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\HotFix");
    scan_key_names(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages");
    scan_uninstall(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    scan_uninstall(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d unique KB(s)%s%s\n", g_kbcount,
                 filter[0] ? ", filter=" : "", filter[0] ? filter : "");
    for (i = 0; i < g_kbcount; i++) {
        if (!ci_contains(g_kb[i], filter)) continue;
        BeaconPrintf(CALLBACK_OUTPUT, "  %s\n", g_kb[i]);
        shown++;
    }
    if (!g_kbcount)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  (no KB entries found; the CBS store may be unreadable)\n");
    else if (!shown)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no KB matched the filter)\n");
}
