/*
 * bof-syscachehive [system-hive-path]
 *
 * Parse the Application Compatibility Cache (ShimCache) from the SYSTEM hive.
 *
 *   HKLM\SYSTEM\<ControlSet>\Control\Session Manager\AppCompatCache
 *       value AppCompatCache
 *
 * With no argument the live registry is read.  With a path, an offline SYSTEM
 * hive (or a copy) is opened with RegLoadAppKeyA and every ControlSetNNN is
 * parsed.
 *
 * Windows 10/11 entries use the "10ts" record layout: signature, unknown,
 * entry size, UTF-16 path, FILETIME ($STANDARD_INFORMATION mtime), then a
 * trailing tagged data blob.  Tag 0x100 in that blob is the executed marker.
 * Windows 8.x "00ts" records are parsed the same way and a UTF-16 string scan
 * is used when a build's layout differs.
 *
 * The timestamp is NOT an execution time: it is the target file's last
 * modified time when the entry was recorded.  Only the 0x100 tag is
 * execution evidence.  See bof-prefetchlist and bof-amcachehunt for stronger
 * execution artifacts.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "hivehelp.h"

#define MAX_ENTRIES 5000

static unsigned int rd32(const BYTE *p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) |
           ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

static unsigned short rd16(const BYTE *p)
{
    return (unsigned short)((unsigned int)p[0] | ((unsigned int)p[1] << 8));
}

static unsigned long long rd64(const BYTE *p)
{
    return (unsigned long long)rd32(p) |
           ((unsigned long long)rd32(p + 4) << 32);
}

static int has_tag(const BYTE *data, unsigned int n, unsigned int tag)
{
    unsigned int i = 0;
    while (i + 8 <= n) {
        unsigned int t = rd32(data + i);
        unsigned int sz = rd32(data + i + 4);
        if (sz > n - i - 8) break;
        if (t == tag) return 1;
        i += 8 + sz;
        i = (i + 3) & ~3u;
    }
    return 0;
}

static void utf16_out(const BYTE *p, int chars, char *out, int outsz)
{
    int i, o = 0;
    for (i = 0; i < chars && o < outsz - 1; i++) {
        unsigned short c = rd16(p + i * 2);
        if (c == 0) break;
        out[o++] = (c > 0 && c < 0x80) ? (char)c : '?';
    }
    out[o] = 0;
}

static int looks_like_path(const char *s)
{
    int n = bof_strlen(s);
    if (n < 6) return 0;
    if (!((s[1] == ':' && (s[2] == '\\' || s[2] == '/')) ||
          bof_strncmp(s, "\\??\\", 4) == 0 ||
          bof_strncmp(s, "\\\\", 2) == 0 ||
          bof_strncmp(s, "\\Device\\", 8) == 0 ||
          bof_strncmp(s, "\\VOLUME{", 8) == 0 ||
          bof_strncmp(s, "\\volume{", 8) == 0))
        return 0;
    {
        static const char *ext[] = {
            ".exe", ".dll", ".sys", ".com", ".scr", ".ps1", ".bat",
            ".cmd", ".msi", ".cpl", ".ocx", ".drv", NULL
        };
        int i;
        char low[1024];
        bof_strncpy(low, s, sizeof(low));
        for (i = 0; low[i]; i++)
            if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
        for (i = 0; ext[i]; i++)
            if (bof_strstr(low, ext[i])) return 1;
    }
    return 0;
}

static int heuristic_scan(const BYTE *d, unsigned int n)
{
    unsigned int i;
    int found = 0;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "    [!] entry layout not recognised; extracting UTF-16 paths\n");
    for (i = 0; i + 12 < n && found < 400; i += 2) {
        char path[1024];
        unsigned int chars = 0;
        /* A path begins with a printable ASCII WCHAR, usually a drive letter. */
        if (rd16(d + i) < 0x20 || rd16(d + i) > 0x7e) continue;
        while (i + (chars + 1) * 2 + 1 < n && chars < 511) {
            unsigned short c = rd16(d + i + chars * 2);
            if (c == 0) break;
            chars++;
        }
        if (chars < 6 || chars > 500) continue;
        utf16_out(d + i, (int)chars, path, sizeof(path));
        if (!looks_like_path(path)) continue;
        BeaconPrintf(CALLBACK_OUTPUT, "    %s\n", path);
        found++;
        i += chars * 2;
    }
    if (!found)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "    no plausible path strings were found in the blob\n");
    return found;
}

static int parse_cache(const BYTE *d, unsigned int n, const char *label)
{
    unsigned int hdr, pos = 0;
    int index = 0, executed = 0;

    if (!d || n < 8) {
        BeaconPrintf(CALLBACK_OUTPUT, "  [%s] <value too short>\n", label);
        return 0;
    }

    if (rd32(d) == 0xdeadbeefu || rd32(d) == 0xbadc0ffeu ||
        rd32(d) == 0xbadc0feeu) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [%s] legacy XP/Vista/Win7 ShimCache format is not "
                     "parsed; use a dedicated parser\n", label);
        return 0;
    }

    hdr = rd32(d);
    if (hdr + 12 <= n &&
        (bof_memcmp(d + hdr, "10ts", 4) == 0 ||
         bof_memcmp(d + hdr, "00ts", 4) == 0)) {
        pos = hdr;
    } else {
        for (pos = 0; pos + 12 <= n; pos += 4) {
            if (bof_memcmp(d + pos, "10ts", 4) == 0 ||
                bof_memcmp(d + pos, "00ts", 4) == 0)
                break;
        }
        if (pos + 12 > n) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  [%s] no 10ts/00ts entry found (header=0x%x)\n",
                         label, hdr);
            return heuristic_scan(d, n);
        }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "  [%s] entries start at 0x%x\n", label, pos);
    while (pos + 12 <= n && index < MAX_ENTRIES) {
        const BYTE *e = d + pos;
        unsigned int entrysize, next, bodylen, pathsize, after, datasz;
        char path[1024], when[32];
        unsigned long long ft;
        int exec_state;

        if (bof_memcmp(e, "10ts", 4) != 0 && bof_memcmp(e, "00ts", 4) != 0) {
            /* Resynchronise rather than giving up on the whole blob. */
            unsigned int s;
            int found = 0;
            for (s = pos + 4; s + 12 <= n; s += 4) {
                if (bof_memcmp(d + s, "10ts", 4) == 0 ||
                    bof_memcmp(d + s, "00ts", 4) == 0) {
                    pos = s;
                    found = 1;
                    break;
                }
            }
            if (!found) break;
            continue;
        }

        entrysize = rd32(e + 8);
        next = pos + 12 + entrysize;
        if (entrysize < 14 || next > n) break;

        bodylen = entrysize;
        pathsize = rd16(e + 12);
        if (!pathsize || (pathsize & 1) || 2u + pathsize + 12u > bodylen) {
            pos += 4;
            continue;
        }
        utf16_out(e + 14, (int)(pathsize / 2), path, sizeof(path));
        after = 2 + pathsize;
        ft = rd64(e + 12 + after);
        after += 8;
        datasz = rd32(e + 12 + after);
        after += 4;
        if (after + datasz > bodylen) datasz = 0;

        exec_state = has_tag(e + 12 + after, datasz, 0x100);
        if (exec_state) executed++;

        bof_ft_str(ft, when, sizeof(when));
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %4d  %-90s  mtime=%s UTC  exec=%s\n",
                     index, path[0] ? path : "(empty)",
                     ft ? when : "-",
                     exec_state ? "yes (tag 0x100)" : "unknown");
        index++;
        pos = next;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "  [%s] %d entr%s, %d with the executed tag\n",
                 label, index, index == 1 ? "y" : "ies", executed);
    return index;
}

/* Read a REG_BINARY value of unknown size. */
static int read_blob(HKEY key, const char *name, BYTE **out, DWORD *outsz)
{
    DWORD type = 0, size = 0;
    LONG rc;
    BYTE *p;

    *out = NULL;
    *outsz = 0;
    rc = ADVAPI32$RegQueryValueExA(key, name, NULL, &type, NULL, &size);
    if (rc != ERROR_SUCCESS || !size || size > 0x04000000) return -1;
    p = (BYTE *)KERNEL32$VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE,
                                      PAGE_READWRITE);
    if (!p) return -1;
    rc = ADVAPI32$RegQueryValueExA(key, name, NULL, &type, p, &size);
    if (rc != ERROR_SUCCESS) {
        KERNEL32$VirtualFree(p, 0, MEM_RELEASE);
        return -1;
    }
    *out = p;
    *outsz = size;
    return 0;
}

static void parse_control_set(HKEY parent, const char *cs)
{
    char path[512];
    HKEY key = NULL;
    BYTE *blob = NULL;
    DWORD size = 0;

    bof_snprintf(path, sizeof(path),
                 "%s\\Control\\Session Manager\\AppCompatCache", cs);
    if (ADVAPI32$RegOpenKeyExA(parent, path, 0, KEY_READ | 0x0100, &key)
        != ERROR_SUCCESS) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [%s] AppCompatCache key not present\n", cs);
        return;
    }
    if (read_blob(key, "AppCompatCache", &blob, &size) != 0) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [%s] AppCompatCache value missing/unreadable\n", cs);
        ADVAPI32$RegCloseKey(key);
        return;
    }
    ADVAPI32$RegCloseKey(key);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s] %lu byte(s)\n",
                 cs, (unsigned long)size);
    parse_cache(blob, size, cs);
    KERNEL32$VirtualFree(blob, 0, MEM_RELEASE);
}

void go(char *args, int alen)
{
    datap parser;
    char *path = NULL;
    int plen = 0;
    int total = 0;

    if (args && alen > 0) {
        BeaconDataParse(&parser, args, alen);
        path = BeaconDataExtract(&parser, &plen);
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ ShimCache (AppCompatCache) ================\n");

    if (path && path[0]) {
        bof_hive_handle hive;
        DWORD index = 0;

        BeaconPrintf(CALLBACK_OUTPUT, "[*] offline hive: %s\n", path);
        if (bof_hive_open(path, &hive, 0) != 0) return;
        for (;;) {
            char name[256];
            DWORD nlen = sizeof(name);
            LONG rc = ADVAPI32$RegEnumKeyExA(hive.key, index++, name, &nlen,
                                             NULL, NULL, NULL, NULL);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) break;
            if (bof_strncmp(name, "ControlSet", 10) != 0) continue;
            total += 1;
            parse_control_set(hive.key, name);
        }
        if (!total)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  [!] the hive has no ControlSetNNN keys; is this a "
                         "SYSTEM hive?\n");
        bof_hive_close(&hive);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "[*] live registry\n");
        parse_control_set(HKEY_LOCAL_MACHINE,
                          "SYSTEM\\CurrentControlSet");
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] ShimCache mtime is the file's $STANDARD_INFORMATION "
                 "modified time, not an execution time\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] only the Win10+ tag 0x100 (or a Prefetch/Amcache/BAM "
                 "record) is execution evidence\n");
}
