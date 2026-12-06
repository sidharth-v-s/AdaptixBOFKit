/*
 * bof-gpoforcepush [arguments]
 *
 * Run `gpupdate.exe` locally to reapply policy.  The optional argument string
 * is passed through to gpupdate, for example "/force" or
 * "/target:computer /force".  Default is "/force".
 *
 * This is a convenience wrapper around the built-in client; it does not push
 * policy to remote hosts (that requires a DC/management channel).
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

void go(char *args, int alen)
{
    datap parser;
    char *extra = "";
    int elen = 0;
    char cmdline[2048];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 0;

    BeaconDataParse(&parser, args, alen);
    extra = BeaconDataExtract(&parser, &elen);
    if (!extra || !extra[0]) extra = "/force";

    bof_strncpy(cmdline, "gpupdate.exe ", sizeof(cmdline));
    bof_strncat(cmdline, extra, sizeof(cmdline) - bof_strlen(cmdline) - 1);

    BeaconPrintf(CALLBACK_OUTPUT, "================ gpupdate ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] running: %s\n", cmdline);

    bof_memzero(&si, sizeof(si));
    bof_memzero(&pi, sizeof(pi));
    si.cb = sizeof(si);

    if (!KERNEL32$CreateProcessA(NULL, cmdline, NULL, NULL, FALSE,
                                 CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        bof_error_win32("CreateProcess(gpupdate.exe)", KERNEL32$GetLastError(),
                        "cannot start the Group Policy client");
        return;
    }

    KERNEL32$WaitForSingleObject(pi.hProcess, 120000);
    if (KERNEL32$GetExitCodeProcess(pi.hProcess, &code))
        BeaconPrintf(CALLBACK_OUTPUT, "[+] gpupdate exited with %lu\n",
                     (unsigned long)code);
    else
        BeaconPrintf(CALLBACK_OUTPUT, "[*] gpupdate finished (exit code unavailable)\n");

    KERNEL32$CloseHandle(pi.hThread);
    KERNEL32$CloseHandle(pi.hProcess);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] a forced update can trigger logon/startup scripts and is "
                 "visible to endpoint monitoring\n");
}
