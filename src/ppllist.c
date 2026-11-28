/*
 * bof-ppllist [all]
 *
 * Enumerate protected processes and their protection level with
 * NtQueryInformationProcess(ProcessProtectionInformation = 61).  The query
 * returns one PS_PROTECTION byte:
 *
 *   bits 0-2  type   0 none, 1 PPL (light), 2 PP (full)
 *   bit  3    audit
 *   bits 4-7  signer 1 Authenticode, 2 CodeGen, 3 Antimalware, 4 Lsa,
 *                    5 Windows, 6 WinTcb, 7 WinSystem, 8 Store App
 *
 * With no argument only non-zero protection is listed; "all" also lists
 * normal processes.  Protected processes that cannot be opened are counted
 * separately (they are often the most interesting ones).
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static const char *type_name(unsigned t)
{
    switch (t) {
    case 0: return "none";
    case 1: return "PPL";
    case 2: return "PP";
    }
    return "?";
}

static const char *signer_name(unsigned s)
{
    switch (s) {
    case 0: return "None";
    case 1: return "Authenticode";
    case 2: return "CodeGen";
    case 3: return "Antimalware";
    case 4: return "Lsa";
    case 5: return "Windows";
    case 6: return "WinTcb";
    case 7: return "WinSystem";
    case 8: return "StoreApp";
    }
    return "?";
}

static int is_interesting(const char *name)
{
    static const char *names[] = {
        "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "services.exe",
        "winlogon.exe", "msmpeng.exe", "mpdefendercoreservice.exe",
        "mssense.exe", "securityhealthservice.exe", "sgrmbroker.exe",
        "fontdrvhost.exe", "dwm.exe", "lsaiso.exe", "msmpsvc.exe",
        NULL
    };
    int i;
    for (i = 0; names[i]; i++)
        if (bof_stricmp(name, names[i]) == 0) return 1;
    return 0;
}

void go(char *args, int alen)
{
    datap parser;
    char *mode = "";
    int mlen = 0, show_all = 0;
    HANDLE snap;
    PROCESSENTRY32 pe;
    int protected_count = 0, inaccessible = 0, total = 0, interesting = 0;

    if (args && alen > 0) {
        BeaconDataParse(&parser, args, alen);
        mode = BeaconDataExtract(&parser, &mlen);
        if (mode && bof_stricmp(mode, "all") == 0) show_all = 1;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ protected processes ================\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-7s %-28s %-5s %-14s %-6s %s\n",
                 "PID", "Image", "Type", "Signer", "Audit", "Level");

    snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        bof_error_win32("CreateToolhelp32Snapshot(process)",
                        KERNEL32$GetLastError(), "process list unavailable");
        return;
    }

    bof_memzero(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (KERNEL32$Process32First(snap, &pe)) {
        do {
            HANDLE hp;
            UCHAR level = 0;
            ULONG ret = 0;
            NTSTATUS st;

            total++;
            hp = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                      FALSE, pe.th32ProcessID);
            if (!hp) {
                if (is_interesting(pe.szExeFile)) inaccessible++;
                pe.dwSize = sizeof(pe);
                continue;
            }
            st = NTDLL$NtQueryInformationProcess(hp, 61, &level,
                                                 sizeof(level), &ret);
            KERNEL32$CloseHandle(hp);
            if (st < 0) {
                pe.dwSize = sizeof(pe);
                continue;
            }

            if (level) {
                unsigned type = level & 0x7;
                unsigned audit = (level >> 3) & 0x1;
                unsigned signer = (level >> 4) & 0xf;
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  %-7lu %-28s %-5s %-14s %-6s 0x%02x\n",
                             (unsigned long)pe.th32ProcessID, pe.szExeFile,
                             type_name(type), signer_name(signer),
                             audit ? "yes" : "no", (unsigned)level);
                protected_count++;
            } else if (show_all && is_interesting(pe.szExeFile)) {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  %-7lu %-28s %-5s %-14s %-6s 0x%02x\n",
                             (unsigned long)pe.th32ProcessID, pe.szExeFile,
                             "none", "-", "-", 0);
                interesting++;
            }
            pe.dwSize = sizeof(pe);
        } while (KERNEL32$Process32Next(snap, &pe));
    }
    KERNEL32$CloseHandle(snap);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d process(es) scanned, %d protected\n",
                 total, protected_count);
    if (inaccessible)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] %d security-relevant process(es) could not be opened "
                     "(PP/PPL or access denied)\n", inaccessible);
    if (show_all && interesting)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] %d normal security-relevant process(es) shown\n",
                     interesting);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] a protected process cannot be opened even by admin; "
                 "that is the point of PPL\n");
}
