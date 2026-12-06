/*
 * bof-filedel-secure <path> [passes]
 *
 * Overwrite a file with zeroes, flush it, then delete it.  Useful for
 * credential/config files that should not be recoverable from the live
 * filesystem.  This is not a forensic erase: SSD wear levelling, VSS
 * snapshots, backups and USN/journal copies can retain the original data.
 *
 * Two passes are enough for the usual case; more passes increase runtime
 * without changing the SSD caveat.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static int overwrite(const char *path, int passes)
{
    HANDLE h;
    LARGE_INTEGER sz;
    unsigned char buf[4096];
    int p;
    DWORD wrote;

    h = KERNEL32$CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ, NULL, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    if (!KERNEL32$GetFileSizeEx(h, &sz)) {
        KERNEL32$CloseHandle(h);
        return -1;
    }
    bof_memzero(buf, sizeof(buf));

    for (p = 0; p < passes && sz.QuadPart > 0; p++) {
        /* A single sequential write from offset 0 covers the file. */
        /* Reopen each pass to reset the file pointer. */
        KERNEL32$CloseHandle(h);
        h = KERNEL32$CreateFileA(path, GENERIC_WRITE, 0, NULL,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE)
            return -1;
        {
            LONGLONG left = sz.QuadPart;
            while (left > 0) {
                DWORD chunk = left > (LONGLONG)sizeof(buf) ? (DWORD)sizeof(buf)
                                                           : (DWORD)left;
                if (!KERNEL32$WriteFile(h, buf, chunk, &wrote, NULL) ||
                    wrote == 0)
                    break;
                left -= wrote;
            }
        }
        KERNEL32$FlushFileBuffers(h);
    }
    if (h != INVALID_HANDLE_VALUE)
        KERNEL32$CloseHandle(h);
    return 0;
}

void go(char *args, int alen)
{
    datap parser;
    char *path, *passesarg = "2";
    int plen = 0, slen = 0, passes;
    char tmp[1200];

    BeaconDataParse(&parser, args, alen);
    path = BeaconDataExtract(&parser, &plen);
    passesarg = BeaconDataExtract(&parser, &slen);
    if (!path || !path[0]) {
        BeaconPrintf(CALLBACK_ERROR,
                     "usage: filedel-secure <path> [passes]\n");
        return;
    }
    passes = (passesarg && passesarg[0]) ? bof_atoi(passesarg) : 2;
    if (passes < 1) passes = 1;
    if (passes > 8) passes = 8;

    BeaconPrintf(CALLBACK_OUTPUT, "================ secure file delete ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %s (%d pass(es))\n", path, passes);

    if (overwrite(path, passes) != 0) {
        bof_error_win32("CreateFile/GetFileSizeEx",
                        KERNEL32$GetLastError(),
                        "cannot open the file for overwrite");
        bof_error_context("path", path);
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[+] overwritten and flushed\n");

    bof_strncpy(tmp, path, sizeof(tmp));
    KERNEL32$SetFileAttributesA(tmp, FILE_ATTRIBUTE_NORMAL);
    if (KERNEL32$DeleteFileA(tmp))
        BeaconPrintf(CALLBACK_OUTPUT, "[+] deleted\n");
    else
        bof_error_win32("DeleteFile", KERNEL32$GetLastError(),
                        "the overwritten file could not be deleted");

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] VSS snapshots, backups, SSD wear levelling and the USN "
                 "journal may still hold the original content\n");
}
