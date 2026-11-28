/*
 * bof-pplkill <pid> [force]
 *
 * Terminate a process, reporting its protection level first.
 *
 * Protected Process Light (PPL) processes cannot be terminated from user mode
 * even as SYSTEM.  This BOF deliberately does NOT perform blind kernel writes
 * or BYOVD exploitation: when the target is protected it reports the signer
 * and level and stops, pointing at bof-vulndrivers for a driver candidate.
 *
 * With no pid (or 0) it enumerates protected processes instead.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "prochunt.h"

static int enable_debug(void)
{
    HANDLE tok = NULL;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    int ok = 0;

    if (!ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(),
                                   TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return 0;
    if (ADVAPI32$LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = ADVAPI32$AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) &&
             KERNEL32$GetLastError() == ERROR_SUCCESS;
    }
    KERNEL32$CloseHandle(tok);
    return ok;
}

static int protection_of(HANDLE hp, DWORD *prot)
{
    ULONG value = 0;
    DWORD ret = 0;
    NTSTATUS st;

    *prot = 0;
    st = NTDLL$NtQueryInformationProcess(hp, 61 /* ProcessProtectionInformation */,
                                         &value, sizeof(value), &ret);
    if (st < 0) return -1;
    *prot = value;
    return 0;
}

static const char *signer_name(DWORD signer)
{
    switch (signer) {
    case 0: return "None";
    case 1: return "Authenticode";
    case 2: return "CodeGen";
    case 3: return "Antimalware";
    case 4: return "Lsa";
    case 5: return "Windows";
    case 6: return "WinTcb";
    case 7: return "WinSystem";
    case 8: return "App";
    }
    return "?";
}

static const char *level_name(DWORD level)
{
    switch (level) {
    case 0: return "none";
    case 1: return "light";
    case 2: return "full";
    }
    return "?";
}

static void describe(DWORD prot, char *out, int outsz)
{
    DWORD level = prot & 0x7;
    DWORD signer = (prot >> 4) & 0xf;

    if (!prot) {
        bof_strcpy(out, "unprotected");
        return;
    }
    bof_snprintf(out, outsz, "%s (level=%s, signer=%s, raw=0x%02lx)",
                 level ? "PROTECTED" : "unprotected",
                 level_name(level), signer_name(signer),
                 (unsigned long)prot);
}

static int protected_cb(const bof_proc_entry *pe, void *ctx)
{
    HANDLE hp;
    DWORD prot = 0;

    (void)ctx;
    if (pe->pid == 0 || pe->pid == 4) return 0;
    hp = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe->pid);
    if (!hp) return 0;
    if (protection_of(hp, &prot) == 0 && prot) {
        char desc[128];
        describe(prot, desc, sizeof(desc));
        BeaconPrintf(CALLBACK_OUTPUT, "  PID %-6lu %-24s %s\n",
                     (unsigned long)pe->pid,
                     pe->image[0] ? pe->image : "?", desc);
    }
    KERNEL32$CloseHandle(hp);
    return 0;
}

void go(char *args, int alen)
{
    datap parser;
    int pid = 0, force = 0;
    HANDLE hp;
    DWORD prot = 0;
    char desc[128];
    int dbg;

    BeaconDataParse(&parser, args, alen);
    pid = BeaconDataInt(&parser);
    force = BeaconDataInt(&parser);
    dbg = enable_debug();

    BeaconPrintf(CALLBACK_OUTPUT, "================ Protected process control ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] SeDebugPrivilege: %s\n",
                 dbg ? "enabled" : "not available");

    if (pid <= 0) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-9s %-24s %s\n", "PID", "IMAGE", "PROTECTION");
        if (bof_enum_processes(protected_cb, NULL) != 0) {
            bof_error_text("process enumeration",
                           "NtQuerySystemInformation failed");
            return;
        }
        BeaconPrintf(CALLBACK_OUTPUT,
                     "\n[*] pass a pid to attempt termination\n");
        return;
    }

    hp = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!hp) {
        bof_error_win32("OpenProcess", KERNEL32$GetLastError(),
                        "the process cannot be queried; it may be protected or gone");
        bof_error_num("pid", (unsigned long long)pid);
        return;
    }

    if (protection_of(hp, &prot) != 0) {
        bof_error_win32("NtQueryInformationProcess(ProcessProtectionInformation)",
                        KERNEL32$GetLastError(),
                        "protection level is unavailable on this build");
    } else {
        describe(prot, desc, sizeof(desc));
        BeaconPrintf(CALLBACK_OUTPUT, "[*] PID %d protection: %s\n", pid, desc);
    }

    {
        HANDLE th = KERNEL32$OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
        if (th) {
            if (KERNEL32$TerminateProcess(th, 1)) {
                BeaconPrintf(CALLBACK_OUTPUT, "[+] PID %d terminated\n", pid);
            } else {
                bof_error_win32("TerminateProcess", KERNEL32$GetLastError(),
                                "the process survived the termination request");
            }
            KERNEL32$CloseHandle(th);
        } else {
            DWORD err = KERNEL32$GetLastError();
            bof_error_win32("OpenProcess(PROCESS_TERMINATE)", err,
                            "user-mode termination was refused");
            if (prot) {
                BeaconPrintf(CALLBACK_OUTPUT,
                    "[!] target is PPL-protected; a signed driver or a PPL bypass is required.\n");
                BeaconPrintf(CALLBACK_OUTPUT,
                    "[*] this BOF will not perform blind kernel writes. Enumerate candidates with bof-vulndrivers,\n");
                BeaconPrintf(CALLBACK_OUTPUT,
                    "[*] then use a reviewed BYOVD workflow for this specific build.\n");
                if (force)
                    BeaconPrintf(CALLBACK_OUTPUT,
                        "[*] force=1 ignored: no unsafe kernel primitive is shipped here\n");
            } else if (err == ERROR_ACCESS_DENIED) {
                BeaconPrintf(CALLBACK_OUTPUT,
                    "[*] retry from SYSTEM; SeDebugPrivilege alone does not cross a protected boundary\n");
            }
        }
    }

    KERNEL32$CloseHandle(hp);
}
