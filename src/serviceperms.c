/*
 * bof-serviceperms [filter]
 *
 * Find services that the current user can subvert:
 *   - the service binary file is writable
 *   - the directory that holds the binary is writable (DLL/EXE replace)
 *   - the service object grants SERVICE_CHANGE_CONFIG (binpath rewrite)
 *
 * All checks are read-only.  Writability comes from the DACL with AccessCheck
 * plus a temporary-file probe for directories; the service is never started,
 * stopped or reconfigured.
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

/* Extract the executable from a service ImagePath value. */
static void exe_path(const char *cmd, char *out, int outsz)
{
    const char *p = cmd;
    int n = 0;

    out[0] = 0;
    if (!cmd) return;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '"') {
        p++;
        while (*p && *p != '"' && n < outsz - 1) out[n++] = *p++;
        out[n] = 0;
        return;
    }
    /* Unquoted: stop after .exe when present, otherwise at the first space. */
    while (*p && n < outsz - 1) {
        out[n++] = *p;
        if (*p == ' ' && n >= 4 &&
            (out[n - 4] == 'e' || out[n - 4] == 'E') &&
            (out[n - 3] == 'x' || out[n - 3] == 'X') &&
            (out[n - 2] == 'e' || out[n - 2] == 'E') &&
            out[n - 1] == ' ')
            break;
        p++;
    }
    out[n] = 0;
    bof_trim(out);
    if (!bof_strstr(out, ".exe") && !bof_strstr(out, ".EXE")) {
        char *sp = bof_strchr(out, ' ');
        if (sp) *sp = 0;
    } else {
        char *sp = bof_strstr(out, ".exe");
        if (!sp) sp = bof_strstr(out, ".EXE");
        if (sp) sp[4] = 0;
    }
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
    out[0] = 0;
}

static HANDLE impersonation_token(void)
{
    HANDLE proc = KERNEL32$GetCurrentProcess();
    HANDLE tok = NULL, imp = NULL;

    if (!ADVAPI32$OpenProcessToken(proc, TOKEN_QUERY | TOKEN_DUPLICATE, &tok))
        return NULL;
    if (!ADVAPI32$DuplicateTokenEx(tok, TOKEN_QUERY | TOKEN_IMPERSONATE, NULL,
                                   SecurityImpersonation, TokenImpersonation,
                                   &imp)) {
        KERNEL32$CloseHandle(tok);
        return NULL;
    }
    KERNEL32$CloseHandle(tok);
    return imp;
}

/* DACL access check.  Returns 1 when the current user is granted all bits. */
static int dacl_allows(PSECURITY_DESCRIPTOR psd, HANDLE imp, DWORD want,
                       PGENERIC_MAPPING gm)
{
    BYTE privbuf[sizeof(PRIVILEGE_SET) + sizeof(LUID_AND_ATTRIBUTES) * 8];
    DWORD privlen = sizeof(privbuf);
    DWORD granted = 0;
    BOOL ok = FALSE;
    DWORD mask = want;

    ADVAPI32$MapGenericMask(&mask, gm);
    return ADVAPI32$AccessCheck(psd, imp, mask, gm,
                                (PPRIVILEGE_SET)privbuf, &privlen,
                                &granted, &ok) && ok &&
           ((granted & mask) == mask);
}

static int file_writable(const char *path, HANDLE imp)
{
    PSECURITY_DESCRIPTOR psd = NULL;
    PSID owner = NULL, group = NULL;
    PACL dacl = NULL;
    GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                           FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    DWORD rc;
    int ok;

    rc = ADVAPI32$GetNamedSecurityInfoA(path, SE_FILE_OBJECT,
             DACL_SECURITY_INFORMATION, &owner, &group, &dacl, NULL, &psd);
    if (rc != ERROR_SUCCESS) return 0;
    if (!psd) return 0;
    ok = dacl_allows(psd, imp, FILE_WRITE_DATA, &gm);
    KERNEL32$LocalFree(psd);
    return ok;
}

static int service_change_config(SC_HANDLE svc, HANDLE imp)
{
    PSECURITY_DESCRIPTOR psd = NULL;
    PSID owner = NULL, group = NULL;
    PACL dacl = NULL;
    GENERIC_MAPPING gm = {
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS,
        SERVICE_CHANGE_CONFIG,
        SERVICE_START | SERVICE_STOP | SERVICE_PAUSE_CONTINUE,
        SERVICE_ALL_ACCESS
    };
    DWORD rc;
    int ok;

    rc = ADVAPI32$GetSecurityInfo(svc, SE_SERVICE, DACL_SECURITY_INFORMATION,
                                  &owner, &group, &dacl, NULL, &psd);
    if (rc != ERROR_SUCCESS || !psd) return 0;
    ok = dacl_allows(psd, imp, SERVICE_CHANGE_CONFIG, &gm);
    KERNEL32$LocalFree(psd);
    return ok;
}

void go(char *args, int alen)
{
    datap parser;
    char *filter = "";
    int flen = 0;
    SC_HANDLE scm;
    DWORD needed = 0, returned = 0, resume = 0;
    LPBYTE buf = NULL;
    HANDLE imp;
    DWORD total = 0, findings = 0;

    BeaconDataParse(&parser, args, alen);
    filter = BeaconDataExtract(&parser, &flen);
    if (!filter) filter = "";

    imp = impersonation_token();
    if (!imp) {
        bof_error_win32("OpenProcessToken/DuplicateTokenEx",
                        KERNEL32$GetLastError(),
                        "cannot build the impersonation token for AccessCheck");
        return;
    }

    scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        bof_error_win32("OpenSCManager", KERNEL32$GetLastError(),
                        "service control manager is not accessible");
        KERNEL32$CloseHandle(imp);
        return;
    }

    ADVAPI32$EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                                   SERVICE_STATE_ALL, NULL, 0, &needed,
                                   &returned, &resume, NULL);
    if (!needed) {
        bof_error_win32("EnumServicesStatusEx", KERNEL32$GetLastError(),
                        "service enumeration size query failed");
        ADVAPI32$CloseServiceHandle(scm);
        KERNEL32$CloseHandle(imp);
        return;
    }
    buf = (LPBYTE)KERNEL32$VirtualAlloc(NULL, needed, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_READWRITE);
    if (!buf) {
        ADVAPI32$CloseServiceHandle(scm);
        KERNEL32$CloseHandle(imp);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ Service permissions ================\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-32s %-10s %-10s %-10s %s\n",
                 "SERVICE", "FILE-W", "DIR-W", "CHG-CFG", "BINARY");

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
                char exe[1024], dir[1024];
                char rawpath[1024];
                int fw = 0, dw = 0, sc = 0;

                if (!ci_contains(svc[i].lpServiceName, filter)) continue;
                if (svc[i].lpServiceName[0] == 0) continue;

                h = ADVAPI32$OpenServiceA(scm, svc[i].lpServiceName,
                                          SERVICE_QUERY_CONFIG |
                                          READ_CONTROL);
                if (!h) continue;
                cfg = (QUERY_SERVICE_CONFIGA *)cfgbuf;
                bof_memzero(cfgbuf, sizeof(cfgbuf));
                if (ADVAPI32$QueryServiceConfigA(h, cfg, sizeof(cfgbuf),
                                                 &cfgneed)) {
                    bof_strncpy(rawpath, cfg->lpBinaryPathName, sizeof(rawpath));
                    if (bof_strchr(rawpath, '%'))
                        KERNEL32$ExpandEnvironmentStringsA(rawpath, rawpath,
                                                          sizeof(rawpath));
                    exe_path(rawpath, exe, sizeof(exe));
                    if (exe[0] && exe[0] != '\\') {
                        fw = file_writable(exe, imp);
                        dir_of(exe, dir, sizeof(dir));
                        dw = bof_dir_writable(dir);
                    }
                    sc = service_change_config(h, imp);
                    total++;
                    if (fw || dw || sc) {
                        BeaconPrintf(CALLBACK_OUTPUT,
                                     "  %-32s %-10s %-10s %-10s %s\n",
                                     svc[i].lpServiceName,
                                     fw ? "WRITABLE" : "-",
                                     dw ? "WRITABLE" : "-",
                                     sc ? "GRANTED" : "-",
                                     exe[0] ? exe : "?");
                        findings++;
                    }
                }
                ADVAPI32$CloseServiceHandle(h);
            }
        }
    } while (returned > 0 && resume != 0);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %lu service(s) checked, %lu weak path(s)\n",
                 (unsigned long)total, (unsigned long)findings);
    if (!findings)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] no writable binary, directory or binpath change right found\n");

    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
    ADVAPI32$CloseServiceHandle(scm);
    KERNEL32$CloseHandle(imp);
}
