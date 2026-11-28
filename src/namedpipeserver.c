/*
 * bof-namedpipeserver [filter]
 *
 * List named pipe servers and their DACLs.  bof-listpipes only names pipes;
 * this opens each pipe for READ_CONTROL and renders the security descriptor
 * as SDDL, flagging descriptors that grant Everyone / Anonymous / Authenticated
 * Users write access.  No pipe is read from or written to.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static int sddl_dangerous(const char *sddl)
{
    if (bof_strstr(sddl, ";;;WD)")) return 1;
    if (bof_strstr(sddl, ";;;AN)")) return 1;
    if (bof_strstr(sddl, ";;;AU)")) return 1;
    return 0;
}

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

void go(char *args, int alen)
{
    datap parser;
    char *filter = "";
    int flen = 0, count = 0, open_fail = 0, risky = 0;
    WIN32_FIND_DATAA fd;
    HANDLE find;
    char pattern[] = "\\\\.\\pipe\\*";

    BeaconDataParse(&parser, args, alen);
    filter = BeaconDataExtract(&parser, &flen);
    if (!filter) filter = "";

    find = KERNEL32$FindFirstFileA(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE) {
        bof_error_win32("FindFirstFile(\\\\.\\pipe\\*)",
                        KERNEL32$GetLastError(),
                        "cannot enumerate the named pipe namespace");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ Named pipe servers ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "%-44s %-6s %s\n", "PIPE", "STATE", "DACL (SDDL)");

    do {
        char path[512], sd[1024];
        HANDLE h;
        PSECURITY_DESCRIPTOR psd = NULL;
        PACL dacl = NULL;
        PSID owner = NULL, group = NULL;
        DWORD rc;

        if (!ci_contains(fd.cFileName, filter)) continue;

        bof_strncpy(path, "\\\\.\\pipe\\", sizeof(path));
        bof_strncat(path, fd.cFileName, sizeof(path) - bof_strlen(path) - 1);

        h = KERNEL32$CreateFileA(path, READ_CONTROL, 0, NULL, OPEN_EXISTING,
                                 0, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD err = KERNEL32$GetLastError();
            const char *state = (err == ERROR_PIPE_BUSY) ? "BUSY" : "NOINST";
            BeaconPrintf(CALLBACK_OUTPUT, "%-44s %-6s %s\n",
                         fd.cFileName, state,
                         err == ERROR_ACCESS_DENIED ? "<access denied>" : "<no instance>");
            open_fail++;
            continue;
        }

        rc = ADVAPI32$GetSecurityInfo(h, SE_KERNEL_OBJECT,
                                      DACL_SECURITY_INFORMATION |
                                      OWNER_SECURITY_INFORMATION |
                                      GROUP_SECURITY_INFORMATION,
                                      &owner, &group, &dacl, NULL, &psd);
        if (rc != ERROR_SUCCESS) {
            bof_error_win32("GetSecurityInfo(named pipe)", rc,
                            "pipe opened but the DACL is unreadable");
            bof_error_context("pipe", fd.cFileName);
            KERNEL32$CloseHandle(h);
            continue;
        }

        sd[0] = 0;
        {
            LPSTR str = NULL;
            ULONG slen = 0;
            if (ADVAPI32$ConvertSecurityDescriptorToStringSecurityDescriptorA(
                    psd, SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION |
                    GROUP_SECURITY_INFORMATION, &str, &slen)) {
                bof_strncpy(sd, str, sizeof(sd));
                KERNEL32$LocalFree(str);
            } else {
                bof_strcpy(sd, "<sddl failed>");
            }
        }

        BeaconPrintf(CALLBACK_OUTPUT, "%-44s %-6s %s\n", fd.cFileName, "OK",
                     sd[0] ? sd : "-");
        if (sd[0] && sddl_dangerous(sd)) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    [!] permissive DACL: Everyone/Anonymous/Authenticated Users ACE present\n");
            risky++;
        }
        KERNEL32$LocalFree(psd);
        KERNEL32$CloseHandle(h);
        count++;
    } while (KERNEL32$FindNextFileA(find, &fd));

    KERNEL32$FindClose(find);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d pipe(s) inspected, %d could not be opened, %d permissive\n",
                 count, open_fail, risky);
}
