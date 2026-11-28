/*
 * bof-unquotedpaths [filter]
 *
 * Enumerate services whose ImagePath is not quoted and contains spaces, then
 * test every "gap" path Windows would try before the real executable:
 *
 *   C:\Program Files\Acme App\svc.exe
 *     C:\Program.exe
 *     C:\Program Files\Acme.exe
 *     C:\Program Files\Acme App\svc.exe
 *
 * For each gap path the parent directory is probed for write access.  A
 * writable parent means the service can be hijacked by planting that file.
 * Nothing is created except one temporary probe file, deleted immediately.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "prochunt.h"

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

static void dir_of(const char *path, char *out, int outsz)
{
    int n, i;
    bof_strncpy(out, path, outsz);
    n = bof_strlen(out);
    for (i = n - 1; i >= 0; i--) {
        if (out[i] == '\\' || out[i] == '/') {
            out[i] = 0;
            return;
        }
    }
    bof_strcpy(out, ".");
}

static int is_unquoted(const char *cmd)
{
    const char *p = cmd;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '"') return 0;
    if (!bof_strchr(p, ' ')) return 0;
    return 1;
}

static void probe_gaps(const char *cmd, const char *svcname)
{
    char path[1024];
    char *sp;
    int reported = 0;
    const char *p;

    bof_strncpy(path, cmd, sizeof(path));
    bof_trim(path);

    /* Walk each space and test the prefix + ".exe". */
    p = path;
    while ((sp = bof_strchr(p, ' ')) != NULL) {
        char cand[1024], dir[1024];
        int n = (int)(sp - path);
        if (n <= 0 || n >= (int)sizeof(cand) - 5) break;
        bof_memcpy(cand, path, n);
        cand[n] = 0;
        /* Skip a prefix that already ends in a separator. */
        if (cand[n - 1] != '\\' && cand[n - 1] != '/') {
            char *dot = bof_strstr(cand, ".exe");
            if (!dot) dot = bof_strstr(cand, ".EXE");
            if (dot) {
                dot[4] = 0;
            } else {
                bof_strncat(cand, ".exe", sizeof(cand) - bof_strlen(cand) - 1);
            }
            if (KERNEL32$GetFileAttributesA(cand) != INVALID_FILE_ATTRIBUTES) {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "    [i] gap exists: %s (service %s)\n",
                             cand, svcname);
            } else {
                dir_of(cand, dir, sizeof(dir));
                if (bof_dir_writable(dir)) {
                    BeaconPrintf(CALLBACK_OUTPUT,
                                 "    [!] WRITABLE gap: %s  (dir %s)\n",
                                 cand, dir);
                    reported++;
                } else {
                    BeaconPrintf(CALLBACK_OUTPUT,
                                 "    [-] gap not writable: %s\n", cand);
                }
            }
        }
        p = sp + 1;
    }

    /* Also flag the real binary's directory when it is writable. */
    {
        char dir[1024];
        dir_of(path, dir, sizeof(dir));
        if (bof_dir_writable(dir)) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [!] service directory writable: %s\n", dir);
            reported++;
        }
    }

    if (!reported)
        BeaconPrintf(CALLBACK_OUTPUT, "    (no writable gap found)\n");
}

void go(char *args, int alen)
{
    datap parser;
    char *filter = "";
    int flen = 0;
    SC_HANDLE scm;
    DWORD needed = 0, returned = 0, resume = 0;
    LPBYTE buf = NULL;
    DWORD total = 0, unquoted = 0;

    BeaconDataParse(&parser, args, alen);
    filter = BeaconDataExtract(&parser, &flen);
    if (!filter) filter = "";

    scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        bof_error_win32("OpenSCManager", KERNEL32$GetLastError(),
                        "service control manager is not accessible");
        return;
    }

    ADVAPI32$EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                                   SERVICE_STATE_ALL, NULL, 0, &needed,
                                   &returned, &resume, NULL);
    if (!needed) {
        bof_error_win32("EnumServicesStatusEx", KERNEL32$GetLastError(),
                        "service enumeration size query failed");
        ADVAPI32$CloseServiceHandle(scm);
        return;
    }
    buf = (LPBYTE)KERNEL32$VirtualAlloc(NULL, needed, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_READWRITE);
    if (!buf) {
        ADVAPI32$CloseServiceHandle(scm);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ Unquoted service paths ================\n");

    resume = 0;
    do {
        DWORD i;
        returned = 0;
        if (!ADVAPI32$EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32, SERVICE_STATE_ALL, buf, needed, &needed,
                &returned, &resume, NULL)) {
            if (KERNEL32$GetLastError() != ERROR_MORE_DATA) break;
        }
        {
            ENUM_SERVICE_STATUS_PROCESSA *svc =
                (ENUM_SERVICE_STATUS_PROCESSA *)buf;
            for (i = 0; i < returned; i++) {
                SC_HANDLE h;
                QUERY_SERVICE_CONFIGA *cfg;
                BYTE cfgbuf[8192];
                DWORD cfgneed = 0;

                if (!ci_contains(svc[i].lpServiceName, filter)) continue;
                h = ADVAPI32$OpenServiceA(scm, svc[i].lpServiceName,
                                          SERVICE_QUERY_CONFIG);
                if (!h) continue;
                cfg = (QUERY_SERVICE_CONFIGA *)cfgbuf;
                bof_memzero(cfgbuf, sizeof(cfgbuf));
                if (ADVAPI32$QueryServiceConfigA(h, cfg, sizeof(cfgbuf),
                                                 &cfgneed) &&
                    cfg->lpBinaryPathName && cfg->lpBinaryPathName[0]) {
                    total++;
                    {
                        char cmdpath[1024];
                        bof_strncpy(cmdpath, cfg->lpBinaryPathName,
                                    sizeof(cmdpath));
                        if (bof_strchr(cmdpath, '%'))
                            KERNEL32$ExpandEnvironmentStringsA(cmdpath, cmdpath,
                                                              sizeof(cmdpath));
                        if (is_unquoted(cmdpath)) {
                            BeaconPrintf(CALLBACK_OUTPUT, "\n[%s]\n  path: %s\n",
                                         svc[i].lpServiceName, cmdpath);
                            probe_gaps(cmdpath, svc[i].lpServiceName);
                            unquoted++;
                        }
                    }
                }
                ADVAPI32$CloseServiceHandle(h);
            }
        }
    } while (returned > 0 && resume != 0);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %lu service(s) checked, %lu unquoted path(s)\n",
                 (unsigned long)total, (unsigned long)unquoted);

    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
    ADVAPI32$CloseServiceHandle(scm);
}
