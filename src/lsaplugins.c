/*
 * bof-lsaplugins
 *
 * Enumerate LSA authentication / notification / security package lists from
 * the registry, then read the loaded module list of lsass.exe and flag
 * SSP-like DLLs.  This exposes credential-intercepting implants and custom
 * security packages without dumping any secret.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "prochunt.h"
#include "reghelp.h"

#define LSA_KEY "SYSTEM\\CurrentControlSet\\Control\\Lsa"

static void show_multi(const char *value)
{
    HKEY key = NULL;
    DWORD type = 0, size = 0;
    BYTE *buf;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, LSA_KEY, 0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("RegOpenKeyEx(Lsa)", (DWORD)rc,
                        "cannot read the LSA configuration key");
        return;
    }
    rc = ADVAPI32$RegQueryValueExA(key, value, NULL, &type, NULL, &size);
    if (rc != ERROR_SUCCESS || size == 0) {
        ADVAPI32$RegCloseKey(key);
        BeaconPrintf(CALLBACK_OUTPUT, "  %-28s : <not present>\n", value);
        return;
    }
    if (size > 65536) size = 65536;
    buf = (BYTE *)KERNEL32$VirtualAlloc(NULL, size + 2,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) {
        ADVAPI32$RegCloseKey(key);
        return;
    }
    if (ADVAPI32$RegQueryValueExA(key, value, NULL, &type, buf, &size) != ERROR_SUCCESS) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-28s : <read failed>\n", value);
        KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
        ADVAPI32$RegCloseKey(key);
        return;
    }
    buf[size < 65536 ? size : 65535] = 0;
    buf[size + 1 < 65537 ? size + 1 : 65536] = 0;
    BeaconPrintf(CALLBACK_OUTPUT, "  %-28s :\n", value);
    if (type == REG_MULTI_SZ || type == REG_SZ) {
        DWORD off = 0;
        int n = 0;
        while (off < size && n < 64) {
            const char *s = (const char *)buf + off;
            int len = bof_strlen(s);
            if (len) {
                BeaconPrintf(CALLBACK_OUTPUT, "      %s\n", s);
                n++;
            }
            off += (DWORD)len + 1;
            if (!len && off > 1) break;
        }
        if (!n) BeaconPrintf(CALLBACK_OUTPUT, "      (empty)\n");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "      type=%lu size=%lu\n",
                     (unsigned long)type, (unsigned long)size);
    }
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
    ADVAPI32$RegCloseKey(key);
}

static void show_dword(const char *value)
{
    DWORD v = 0;
    if (bof_reg_dword(HKEY_LOCAL_MACHINE, LSA_KEY, value, &v) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  %-28s : %lu\n", value, (unsigned long)v);
}

typedef struct {
    int shown;
} ssp_ctx;

static int is_ssp_like(const char *name)
{
    static const char *known[] = {
        "msv1_0", "kerberos", "negoexts", "pku2u", "cloudap", "wdigest",
        "tspkg", "livessp", "schannel", "credssp", "nego", "ntlm",
        "ssp", "auth", "cred", "logon", "lsa"
    };
    char low[512];
    int i;
    bof_strncpy(low, name, sizeof(low));
    for (i = 0; low[i]; i++)
        if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    for (i = 0; i < (int)(sizeof(known) / sizeof(known[0])); i++)
        if (bof_strstr(low, known[i])) return 1;
    return 0;
}

static void emit_module(const char *name, unsigned long long base,
                        unsigned int size, void *vctx)
{
    ssp_ctx *c = (ssp_ctx *)vctx;
    if (is_ssp_like(name)) {
        BeaconPrintf(CALLBACK_OUTPUT, "  0x%016llx  0x%08x  %s\n",
                     base, size, name);
        c->shown++;
    }
}

static DWORD find_lsass(void)
{
    HANDLE snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    DWORD pid = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    bof_memzero(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (KERNEL32$Process32First(snap, &pe)) {
        do {
            if (bof_stricmp(pe.szExeFile, "lsass.exe") == 0) {
                pid = pe.th32ProcessID;
                break;
            }
            pe.dwSize = sizeof(pe);
        } while (KERNEL32$Process32Next(snap, &pe));
    }
    KERNEL32$CloseHandle(snap);
    return pid;
}

void go(char *args, int alen)
{
    DWORD lsass;
    HANDLE hp;
    unsigned long long peb = 0, params = 0;
    ssp_ctx ctx;

    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ LSA packages ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[registry] %s\n", LSA_KEY);
    show_multi("Authentication Packages");
    show_multi("Notification Packages");
    show_multi("Security Packages");
    show_dword("DisabledDomainCreds");
    show_dword("SecureBoot");
    show_dword("RunAsPPL");
    show_dword("LsaCfgFlags");
    show_dword("NoLmHash");
    show_dword("LimitBlankPasswordUse");
    show_dword("RestrictAnonymous");

    lsass = find_lsass();
    BeaconPrintf(CALLBACK_OUTPUT, "\n[in-memory] lsass.exe PID %lu\n",
                 (unsigned long)lsass);
    if (!lsass) {
        bof_error_text("lsass", "process not found");
        return;
    }
    hp = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                              FALSE, lsass);
    if (!hp) {
        bof_error_win32("OpenProcess(lsass)", KERNEL32$GetLastError(),
                        "reading lsass modules needs elevated PROCESS_VM_READ");
        bof_error_num("pid", (unsigned long long)lsass);
        return;
    }
    if (bof_proc_peb(hp, &peb, &params) != 0) {
        bof_error_win32("NtQueryInformationProcess(lsass)",
                        KERNEL32$GetLastError(),
                        "lsass may be a protected process (RunAsPPL)");
        KERNEL32$CloseHandle(hp);
        return;
    }
    bof_memzero(&ctx, sizeof(ctx));
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-18s %-10s %s\n", "BASE", "SIZE", "SSP-like module");
    if (bof_proc_modules(hp, peb, emit_module, &ctx) < 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  <module list unreadable>\n");
    else
        BeaconPrintf(CALLBACK_OUTPUT, "  (%d SSP-like module(s))\n", ctx.shown);
    KERNEL32$CloseHandle(hp);
}
