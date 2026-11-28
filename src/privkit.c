/*
 * bof-privkit
 *
 * One-pass local privilege-escalation triage:
 *   - token elevation, integrity and enabled privileges
 *   - UAC policy and AlwaysInstallElevated
 *   - autologon credentials (password presence only; value redacted)
 *   - unquoted service paths with a writable directory in the path
 *
 * This is deliberately read-only.  Confirm findings with the dedicated
 * exploitation BOFs (bof-uacbypass, bof-serviceperms, bof-unquotedpaths).
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "prochunt.h"
#include "reghelp.h"

static void show_identity(void)
{
    HANDLE tok = NULL;

    BeaconPrintf(CALLBACK_OUTPUT, "[identity]\n");
    BeaconPrintf(CALLBACK_OUTPUT, "  elevated  : %s\n",
                 bof_is_elevated() == 1 ? "yes" :
                 bof_is_elevated() == 0 ? "no" : "?");
    if (ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(),
                                  TOKEN_QUERY, &tok)) {
        BeaconPrintf(CALLBACK_OUTPUT, "  integrity : %s\n",
                     bof_integrity_name(tok));
        KERNEL32$CloseHandle(tok);
    }
}

static void show_privs(void)
{
    HANDLE tok = NULL;
    DWORD size = 0, i;
    TOKEN_PRIVILEGES *tp;

    if (!ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(),
                                   TOKEN_QUERY, &tok))
        return;
    ADVAPI32$GetTokenInformation(tok, TokenPrivileges, NULL, 0, &size);
    if (!size) { KERNEL32$CloseHandle(tok); return; }
    tp = (TOKEN_PRIVILEGES *)KERNEL32$VirtualAlloc(NULL, size,
             MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!tp) { KERNEL32$CloseHandle(tok); return; }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[enabled privileges]\n");
    if (ADVAPI32$GetTokenInformation(tok, TokenPrivileges, tp, size, &size)) {
        for (i = 0; i < tp->PrivilegeCount; i++) {
            char name[128];
            DWORD n = sizeof(name);
            if (!(tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED))
                continue;
            if (ADVAPI32$LookupPrivilegeNameA(NULL, &tp->Privileges[i].Luid,
                                              name, &n))
                BeaconPrintf(CALLBACK_OUTPUT, "  %s\n", name);
        }
    }
    KERNEL32$VirtualFree(tp, 0, MEM_RELEASE);
    KERNEL32$CloseHandle(tok);
}

static void show_uac(void)
{
    const char *pol = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    DWORD v = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "\n[UAC]\n");
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, pol, "EnableLUA", &v) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  EnableLUA                     : %lu\n",
                     (unsigned long)v);
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, pol, "ConsentPromptBehaviorAdmin", &v) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  ConsentPromptBehaviorAdmin    : %lu\n",
                     (unsigned long)v);
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, pol, "LocalAccountTokenFilterPolicy", &v) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  LocalAccountTokenFilterPolicy : %lu\n",
                     (unsigned long)v);
}

static void show_install_elevated(void)
{
    DWORD v = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "\n[AlwaysInstallElevated]\n");
    if (bof_reg_dword(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
            "AlwaysInstallElevated", &v) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  HKLM : %lu\n", (unsigned long)v);
    if (bof_reg_dword(HKEY_CURRENT_USER,
            "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
            "AlwaysInstallElevated", &v) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  HKCU : %lu\n", (unsigned long)v);
}

static void show_autologon(void)
{
    const char *key = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    char user[256], domain[256], pass[256];

    BeaconPrintf(CALLBACK_OUTPUT, "\n[autologon]\n");
    user[0] = domain[0] = pass[0] = 0;
    bof_reg_str(HKEY_LOCAL_MACHINE, key, "DefaultUserName", user, sizeof(user));
    bof_reg_str(HKEY_LOCAL_MACHINE, key, "DefaultDomainName", domain, sizeof(domain));
    bof_reg_str(HKEY_LOCAL_MACHINE, key, "DefaultPassword", pass, sizeof(pass));
    if (user[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  user   : %s\\%s\n",
                     domain[0] ? domain : ".", user);
    if (pass[0])
        BeaconPrintf(CALLBACK_OUTPUT, "  secret : <present, redacted>\n");
}

static void candidate(const char *svc, const char *path)
{
    char dir[1024], exe[1024];
    int i, last = -1;

    if (!path || !path[0] || path[0] == '"') return;
    if (!bof_strchr(path, ' ')) return;

    bof_strncpy(exe, path, sizeof(exe));
    for (i = 0; exe[i] && exe[i] != ' '; i++) ;
    exe[i] = 0;

    bof_strncpy(dir, exe, sizeof(dir));
    for (i = 0; dir[i]; i++)
        if (dir[i] == '\\' || dir[i] == '/') last = i;
    if (last <= 0) return;
    dir[last] = 0;

    if (!bof_dir_writable(dir)) return;
    BeaconPrintf(CALLBACK_OUTPUT, "  %-36s %s\n", svc, path);
    BeaconPrintf(CALLBACK_OUTPUT, "      writable: %s\n", dir);
}

static void show_services(void)
{
    SC_HANDLE scm;
    DWORD size = 1 << 18, needed = 0, returned = 0, i;
    BYTE *buf;
    ENUM_SERVICE_STATUS_PROCESSA *svc;
    int shown = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "\n[unquoted service paths]\n");
    scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        bof_error_win32("OpenSCManager", KERNEL32$GetLastError(),
                        "cannot enumerate services");
        return;
    }
    buf = (BYTE *)KERNEL32$VirtualAlloc(NULL, size,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { ADVAPI32$CloseServiceHandle(scm); return; }

    if (!ADVAPI32$EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32, SERVICE_STATE_ALL, buf, size, &needed, &returned,
            NULL, NULL)) {
        DWORD err = KERNEL32$GetLastError();
        if (err == ERROR_MORE_DATA && needed > size) {
            KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
            size = needed + 0x10000;
            buf = (BYTE *)KERNEL32$VirtualAlloc(NULL, size,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!buf) { ADVAPI32$CloseServiceHandle(scm); return; }
            if (!ADVAPI32$EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32, SERVICE_STATE_ALL, buf, size, &needed,
                    &returned, NULL, NULL)) {
                bof_error_win32("EnumServicesStatusEx", KERNEL32$GetLastError(),
                                "service enumeration failed");
                KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
                ADVAPI32$CloseServiceHandle(scm);
                return;
            }
        } else {
            bof_error_win32("EnumServicesStatusEx", err,
                            "service enumeration failed");
            KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
            ADVAPI32$CloseServiceHandle(scm);
            return;
        }
    }

    svc = (ENUM_SERVICE_STATUS_PROCESSA *)buf;
    for (i = 0; i < returned && shown < 100; i++) {
        SC_HANDLE h = ADVAPI32$OpenServiceA(scm, svc[i].lpServiceName,
                                            SERVICE_QUERY_CONFIG);
        if (h) {
            DWORD need = 0;
            QUERY_SERVICE_CONFIGA *cfg;
            DWORD cfg_size = 8192;
            cfg = (QUERY_SERVICE_CONFIGA *)KERNEL32$VirtualAlloc(NULL, cfg_size,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (cfg) {
                if (ADVAPI32$QueryServiceConfigA(h, cfg, cfg_size, &need))
                    candidate(svc[i].lpServiceName, cfg->lpBinaryPathName);
                KERNEL32$VirtualFree(cfg, 0, MEM_RELEASE);
            }
            ADVAPI32$CloseServiceHandle(h);
        }
        shown++;
    }

    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
    ADVAPI32$CloseServiceHandle(scm);
    if (!shown) BeaconPrintf(CALLBACK_OUTPUT, "  (no writable unquoted path found)\n");
}

void go(char *args, int alen)
{
    (void)args; (void)alen;
    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ local privilege triage ================\n");
    show_identity();
    show_privs();
    show_uac();
    show_install_elevated();
    show_autologon();
    show_services();
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] triage complete\n");
}
