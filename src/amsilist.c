/*
 * bof-amsilist
 *
 * Enumerate the AMSI provider surface:
 *
 *   HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers
 *     one CLSID per provider, resolved through
 *     HKLM\\SOFTWARE\\Classes\\CLSID\\<guid>\\InprocServer32 to its DLL
 *
 *   HKCU\\SOFTWARE\\Microsoft\\AMSI\\Providers
 *     per-user providers (rare, but a user-writable persistence location)
 *
 *   loaded modules in the current process that look AMSI/AV related
 *
 * Any provider beyond the default Microsoft MpOav.dll is a potential
 * custom-signature hook and therefore a bypass target.  No provider binary
 * is executed or patched.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static void resolve_clsid(const char *guid, char *dll, int dllsz)
{
    char sub[512];
    HKEY key = NULL;
    DWORD type = 0, size = (DWORD)dllsz;

    dll[0] = 0;
    bof_snprintf(sub, sizeof(sub),
                 "SOFTWARE\\Classes\\CLSID\\%s\\InprocServer32", guid);
    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0,
                               KEY_READ | 0x0100, &key) != ERROR_SUCCESS)
        return;
    if (ADVAPI32$RegQueryValueExA(key, "", NULL, &type,
                                  (BYTE *)dll, &size) != ERROR_SUCCESS)
        dll[0] = 0;
    else
        dll[dllsz - 1] = 0;
    ADVAPI32$RegCloseKey(key);
}

static int list_providers(HKEY root, const char *label)
{
    const char *sub = "SOFTWARE\\Microsoft\\AMSI\\Providers";
    HKEY key = NULL;
    DWORD index = 0;
    int n = 0;

    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ | 0x0100, &key)
        != ERROR_SUCCESS)
        return 0;

    BeaconPrintf(CALLBACK_OUTPUT, "[%s]\n", label);
    for (;;) {
        char guid[128], dll[768];
        DWORD glen = sizeof(guid);
        LONG rc = ADVAPI32$RegEnumKeyExA(key, index++, guid, &glen,
                                         NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        resolve_clsid(guid, dll, sizeof(dll));
        BeaconPrintf(CALLBACK_OUTPUT, "  %s\n", guid);
        BeaconPrintf(CALLBACK_OUTPUT, "      dll : %s\n",
                     dll[0] ? dll : "<CLSID/InprocServer32 not readable>");
        n++;
    }
    ADVAPI32$RegCloseKey(key);
    if (!n) BeaconPrintf(CALLBACK_OUTPUT, "  (none registered)\n");
    return n;
}

static int av_like(const char *name)
{
    static const char *words[] = {
        "amsi", "mpengine", "mpcomm", "mpoav", "mprtp", "mpclient",
        "defender", "mpsigstub", "av", "edr", "scan", "protect",
        "symantec", "mcafee", "kaspersky", "sophos", "eset", "trend",
        "crowdstrike", "sentinel"
    };
    char low[256];
    int i;
    bof_strncpy(low, name, sizeof(low));
    for (i = 0; low[i]; i++)
        if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    for (i = 0; i < (int)(sizeof(words) / sizeof(words[0])); i++)
        if (bof_strstr(low, words[i])) return 1;
    return 0;
}

static void loaded_modules(void)
{
    HANDLE snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,
                                                    KERNEL32$GetCurrentProcessId());
    MODULEENTRY32 me;
    int hits = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "\n[AMSI/AV modules loaded in this process]\n");
    if (snap == INVALID_HANDLE_VALUE) {
        bof_error_win32("CreateToolhelp32Snapshot(module)",
                        KERNEL32$GetLastError(), "module list unavailable");
        return;
    }
    bof_memzero(&me, sizeof(me));
    me.dwSize = sizeof(me);
    if (KERNEL32$Module32First(snap, &me)) {
        do {
            if (av_like(me.szModule)) {
                BeaconPrintf(CALLBACK_OUTPUT, "  %-36s 0x%016llx\n",
                             me.szModule,
                             (unsigned long long)(ULONG_PTR)me.modBaseAddr);
                hits++;
            }
            me.dwSize = sizeof(me);
        } while (KERNEL32$Module32Next(snap, &me));
    }
    KERNEL32$CloseHandle(snap);
    if (!hits) BeaconPrintf(CALLBACK_OUTPUT, "  (none)\n");
}

void go(char *args, int alen)
{
    int hklm, hkcu;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ AMSI providers ================\n");
    hklm = list_providers(HKEY_LOCAL_MACHINE, "HKLM providers");
    hkcu = list_providers(HKEY_CURRENT_USER, "HKCU providers (user-writable)");
    loaded_modules();

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d machine provider(s), %d per-user provider(s)\n",
                 hklm, hkcu);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] the built-in Microsoft provider is usually MpOav.dll; "
                 "anything else is third-party AMSI logic\n");
}
