/*
 * bof-prefetchlist [filter] [max]
 *
 * Parse the Windows Prefetch directory and report execution evidence:
 *
 *   file name / prefetch hash / format version
 *   executable name from the header
 *   run count and up to eight last-run FILETIMEs
 *   volume device paths touched during the first 10 seconds
 *   the first few DLL/resource paths from the file metrics array
 *
 * Windows 8+ stores the payload as a MAM container compressed with XPRESS
 * Huffman; it is decompressed with RtlDecompressBufferEx.  Uncompressed
 * (legacy) SCCA files are parsed directly.  The .pf file's own last-write
 * time is printed as well, because Prefetch updates it on each run.
 *
 * filter is a case-insensitive substring of the .pf file name; max defaults
 * to 30 files (newest first).
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define MAX_FILES 512

typedef struct {
    char name[MAX_PATH];
    char path[MAX_PATH * 2];
    unsigned long long writeft;
    unsigned long long size;
} pf_file;

static unsigned int rd32(const BYTE *p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) |
           ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

static unsigned long long rd64(const BYTE *p)
{
    return (unsigned long long)rd32(p) |
           ((unsigned long long)rd32(p + 4) << 32);
}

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

static void u16str(const BYTE *base, unsigned int n, unsigned int chars,
                   char *out, int outsz)
{
    unsigned int i;
    int o = 0;
    if (outsz <= 0) return;
    for (i = 0; i < chars && o < outsz - 1; i++) {
        unsigned int off = i * 2;
        unsigned short c;
        if (off + 1 >= n) break;
        c = (unsigned short)(base[off] | (base[off + 1] << 8));
        if (c == 0) break;
        out[o++] = (c > 0 && c < 0x80) ? (char)c : '?';
    }
    out[o] = 0;
}

static int collect_files(pf_file *files, int maxfiles)
{
    char dir[MAX_PATH], pattern[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int n = 0;

    if (!KERNEL32$ExpandEnvironmentStringsA("%SystemRoot%\\Prefetch",
                                            dir, sizeof(dir))) {
        bof_error_win32("ExpandEnvironmentStrings", KERNEL32$GetLastError(),
                        "%SystemRoot% could not be expanded");
        return -1;
    }
    bof_snprintf(pattern, sizeof(pattern), "%s\\*.pf", dir);
    h = KERNEL32$FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        bof_error_win32("FindFirstFileA(Prefetch\\*.pf)",
                        KERNEL32$GetLastError(),
                        "the Prefetch directory needs administrator access");
        return -1;
    }
    do {
        if (n >= maxfiles) break;
        bof_strncpy(files[n].name, fd.cFileName, sizeof(files[n].name));
        bof_snprintf(files[n].path, sizeof(files[n].path), "%s\\%s",
                     dir, fd.cFileName);
        files[n].writeft = ((unsigned long long)fd.ftLastWriteTime.dwHighDateTime << 32) |
                           fd.ftLastWriteTime.dwLowDateTime;
        files[n].size = ((unsigned long long)fd.nFileSizeHigh << 32) |
                        fd.nFileSizeLow;
        n++;
    } while (KERNEL32$FindNextFileA(h, &fd));
    KERNEL32$FindClose(h);

    /* Newest first (insertion sort; the list is small). */
    {
        int i, j;
        for (i = 1; i < n; i++) {
            pf_file key = files[i];
            j = i - 1;
            while (j >= 0 && files[j].writeft < key.writeft) {
                files[j + 1] = files[j];
                j--;
            }
            files[j + 1] = key;
        }
    }
    return n;
}

static BYTE *decompress_mam(const BYTE *raw, unsigned int rawlen,
                            unsigned int *outlen, NTSTATUS *status)
{
    unsigned int usize;
    BYTE *out = NULL;
    ULONG ws1 = 0, ws2 = 0, final = 0;
    void *ws = NULL;
    NTSTATUS st;

    *outlen = 0;
    *status = 0;
    if (rawlen < 12 || raw[0] != 'M' || raw[1] != 'A' || raw[2] != 'M' ||
        (raw[3] & 0x7f) != 4)
        return NULL;
    usize = rd32(raw + 4);
    if (usize < 84 || usize > 0x04000000) return NULL;

    out = (BYTE *)KERNEL32$VirtualAlloc(NULL, usize, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_READWRITE);
    if (!out) return NULL;

    st = NTDLL$RtlGetCompressionWorkSpaceSize(COMPRESSION_FORMAT_XPRESS_HUFF,
                                              &ws1, &ws2);
    if (st < 0 || !ws1) ws1 = 0x10000;
    ws = KERNEL32$VirtualAlloc(NULL, ws1, MEM_COMMIT | MEM_RESERVE,
                               PAGE_READWRITE);
    if (!ws) {
        KERNEL32$VirtualFree(out, 0, MEM_RELEASE);
        return NULL;
    }
    st = NTDLL$RtlDecompressBufferEx(COMPRESSION_FORMAT_XPRESS_HUFF,
                                     out, usize,
                                     (PUCHAR)(raw + 8), rawlen - 8,
                                     &final, ws);
    KERNEL32$VirtualFree(ws, 0, MEM_RELEASE);
    if (st < 0 || !final) {
        *status = st;
        KERNEL32$VirtualFree(out, 0, MEM_RELEASE);
        return NULL;
    }
    *outlen = final;
    return out;
}

static void print_time(const char *label, const BYTE *p, unsigned int len,
                       unsigned int off)
{
    char when[32];
    unsigned long long ft;

    if (off + 8 > len) return;
    ft = rd64(p + off);
    if (!ft) return;
    bof_ft_str(ft, when, sizeof(when));
    BeaconPrintf(CALLBACK_OUTPUT, "      %-18s : %s UTC\n", label, when);
}

static void parse_pf(const char *filename, unsigned long long writeft,
                     unsigned long long disksize, const BYTE *d,
                     unsigned int n)
{
    unsigned int version, hash, metrics_off, nmetrics, strings_off;
    unsigned int volumes_off, nvol, i;
    char exe[128], when[32];
    const BYTE *fi;

    if (n < 84 || bof_memcmp(d + 4, "SCCA", 4) != 0) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "\n[%s] unrecognised payload (first bytes %02x %02x %02x "
                     "%02x)\n", filename, d[0], d[1], d[2], d[3]);
        return;
    }

    version = rd32(d);
    hash = rd32(d + 76);
    u16str(d + 16, 60, 30, exe, sizeof(exe));
    fi = d + 84;

    bof_ft_str(writeft, when, sizeof(when));
    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s]\n", filename);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "      version           : %u   hash=0x%08x   file=%llu bytes\n",
                 version, hash, disksize);
    BeaconPrintf(CALLBACK_OUTPUT, "      header exe        : %s\n",
                 exe[0] ? exe : "(empty)");
    BeaconPrintf(CALLBACK_OUTPUT, "      .pf last write    : %s UTC\n", when);

    if (n < 84 + 40) {
        BeaconPrintf(CALLBACK_OUTPUT, "      [!] truncated file information\n");
        return;
    }

    metrics_off = rd32(fi + 0);
    nmetrics    = rd32(fi + 4);
    strings_off = rd32(fi + 16);
    volumes_off = rd32(fi + 24);
    nvol        = rd32(fi + 28);

    /* Run count and last-run slots differ per version. */
    if (version == 17) {
        print_time("last run", fi, n, 36);
        if (84 + 60 + 4 <= n)
            BeaconPrintf(CALLBACK_OUTPUT, "      run count         : %lu\n",
                         (unsigned long)rd32(fi + 60));
    } else {
        unsigned int runoff = 0;
        unsigned int nruns = 8;
        if (version == 23) runoff = 68;
        else if (version == 26) runoff = 124;
        else if (version == 30 || version == 31)
            runoff = (metrics_off == 0x128) ? 116 : 124;
        if (runoff && 84 + runoff + 4 <= n)
            BeaconPrintf(CALLBACK_OUTPUT, "      run count         : %lu\n",
                         (unsigned long)rd32(fi + runoff));
        for (i = 0; i < nruns; i++) {
            char label[32];
            unsigned int off = 44 + i * 8;
            unsigned long long ft;
            if (84 + off + 8 > n) break;
            ft = rd64(fi + off);
            if (!ft) continue;
            bof_snprintf(label, sizeof(label), "last run %u", i + 1);
            bof_ft_str(ft, when, sizeof(when));
            BeaconPrintf(CALLBACK_OUTPUT, "      %-18s : %s UTC\n",
                         label, when);
        }
    }

    if (volumes_off && nvol && volumes_off < n) {
        unsigned int entsize = (version == 17) ? 40 :
                               ((version == 30 || version == 31) ? 96 : 104);
        unsigned int shown = nvol > 4 ? 4 : nvol;
        BeaconPrintf(CALLBACK_OUTPUT, "      volumes           : %u\n", nvol);
        for (i = 0; i < shown; i++) {
            unsigned int eoff = volumes_off + i * entsize;
            unsigned int poff, pchars;
            char dev[512];
            if (eoff + 36 > n) break;
            poff = rd32(d + eoff);
            pchars = rd32(d + eoff + 4);
            if (!poff || !pchars || pchars > 255) continue;
            u16str(d + volumes_off + poff, n - (volumes_off + poff),
                   pchars, dev, sizeof(dev));
            BeaconPrintf(CALLBACK_OUTPUT,
                         "        %s  serial=0x%08lx\n",
                         dev[0] ? dev : "(no device path)",
                         (unsigned long)rd32(d + eoff + 16));
        }
    }

    if (metrics_off && nmetrics && strings_off && metrics_off < n &&
        strings_off < n) {
        unsigned int entsize = (version == 17) ? 20 : 32;
        unsigned int nameoff_field = (version == 17) ? 8 : 12;
        unsigned int namechar_field = (version == 17) ? 12 : 16;
        unsigned int shown = nmetrics > 10 ? 10 : nmetrics;
        BeaconPrintf(CALLBACK_OUTPUT, "      files touched     : %u\n",
                     nmetrics);
        for (i = 0; i < shown; i++) {
            unsigned int eoff = metrics_off + i * entsize;
            unsigned int poff, pchars;
            char path[1024];
            if (eoff + namechar_field + 4 > n) break;
            poff = rd32(d + eoff + nameoff_field);
            pchars = rd32(d + eoff + namechar_field);
            if (!pchars || pchars > 500 || strings_off + poff >= n) continue;
            u16str(d + strings_off + poff, n - (strings_off + poff),
                   pchars, path, sizeof(path));
            if (path[0])
                BeaconPrintf(CALLBACK_OUTPUT, "        %s\n", path);
        }
        if (nmetrics > shown)
            BeaconPrintf(CALLBACK_OUTPUT, "        ... %u more\n",
                         nmetrics - shown);
    }
}

void go(char *args, int alen)
{
    datap parser;
    char *filter = "";
    int flen = 0, max = 30;
    pf_file files[MAX_FILES];
    int nfiles, i, parsed = 0, failed = 0;

    if (args && alen > 0) {
        BeaconDataParse(&parser, args, alen);
        filter = BeaconDataExtract(&parser, &flen);
        max = BeaconDataInt(&parser);
        if (!filter) filter = "";
        if (max <= 0 || max > 300) max = 30;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ Prefetch inventory ================\n");
    nfiles = collect_files(files, MAX_FILES);
    if (nfiles <= 0) return;
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] %d .pf file(s) found; showing up to %d newest%s%s\n",
                 nfiles, max, filter[0] ? " matching " : "",
                 filter[0] ? filter : "");
    BeaconPrintf(CALLBACK_OUTPUT, "\n");

    for (i = 0; i < nfiles && parsed + failed < max; i++) {
        unsigned char *raw = NULL;
        unsigned int rawlen = 0;
        BYTE *payload = NULL;
        unsigned int payloadlen = 0;
        NTSTATUS st = 0;

        if (!ci_contains(files[i].name, filter)) continue;
        if (bof_read_file(files[i].path, &raw, &rawlen) != 0) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "\n[%s]\n      [!] cannot read the file\n",
                         files[i].name);
            failed++;
            continue;
        }

        if (rawlen > 8 && raw[0] == 'M' && raw[1] == 'A' && raw[2] == 'M') {
            payload = decompress_mam(raw, rawlen, &payloadlen, &st);
            if (!payload) {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "\n[%s]\n      [!] MAM decompression failed "
                             "(status=0x%08lx)\n",
                             files[i].name, (unsigned long)st);
                failed++;
                KERNEL32$VirtualFree(raw, 0, MEM_RELEASE);
                continue;
            }
            KERNEL32$VirtualFree(raw, 0, MEM_RELEASE);
        } else {
            payload = (BYTE *)raw;
            payloadlen = rawlen;
        }

        parse_pf(files[i].name, files[i].writeft, files[i].size,
                 payload, payloadlen);
        parsed++;
        if (payload != raw)
            KERNEL32$VirtualFree(payload, 0, MEM_RELEASE);
        else
            KERNEL32$VirtualFree(raw, 0, MEM_RELEASE);
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d file(s) parsed, %d unreadable/unrecognised\n",
                 parsed, failed);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] run count and last-run times are execution evidence; "
                 "Prefetch is deleted by many cleanup tools, so absence is "
                 "not proof of no execution\n");
}
