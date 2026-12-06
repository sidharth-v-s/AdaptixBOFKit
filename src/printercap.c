/*
 * bof-printercap
 *
 * Enumerate installed printer drivers and print monitors as hijack
 * candidates.  A driver whose files live in a user-writable directory, or a
 * third-party monitor DLL, can be replaced by a low-privileged user and then
 * loaded by the spooler (SYSTEM).
 *
 * Read-only.  Requires only the default print permissions.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static void note_path(const char *kind, const char *name, const char *path)
{
    DWORD a;
    if (!path || !path[0])
        return;
    a = KERNEL32$GetFileAttributesA(path);
    BeaconPrintf(CALLBACK_OUTPUT, "  %-8s %-32s %s\n", kind, name ? name : "-", path);
    if (a == INVALID_FILE_ATTRIBUTES)
        BeaconPrintf(CALLBACK_OUTPUT, "           [!] file missing/not readable\n");
    else if (KERNEL32$GetDriveTypeA(path) == DRIVE_REMOTE)
        BeaconPrintf(CALLBACK_OUTPUT, "           [!] remote path\n");
    else if (bof_strstr(path, "\\Users\\") || bof_strstr(path, "\\Temp\\") ||
             bof_strstr(path, "\\ProgramData\\"))
        BeaconPrintf(CALLBACK_OUTPUT, "           [!] user-writable-looking path\n");
}

static void drivers(void)
{
    DWORD need = 0, count = 0, i;
    LPBYTE buf = NULL;
    DRIVER_INFO_2A *di;

    WINSPOOL$EnumPrinterDriversA(NULL, NULL, 2, NULL, 0, &need, &count);
    if (!need) {
        BeaconPrintf(CALLBACK_OUTPUT, "  no printer drivers returned\n");
        return;
    }
    buf = (LPBYTE)KERNEL32$VirtualAlloc(NULL, need, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_READWRITE);
    if (!buf) return;
    if (WINSPOOL$EnumPrinterDriversA(NULL, NULL, 2, buf, need, &need, &count)) {
        di = (DRIVER_INFO_2A *)buf;
        for (i = 0; i < count; i++) {
            BeaconPrintf(CALLBACK_OUTPUT, "  [driver] %s  (%s)\n",
                         di[i].pName ? di[i].pName : "-",
                         di[i].pEnvironment ? di[i].pEnvironment : "-");
            note_path("driver", di[i].pName, di[i].pDriverPath);
            note_path("config", di[i].pName, di[i].pConfigFile);
            note_path("data", di[i].pName, di[i].pDataFile);
        }
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  EnumPrinterDrivers(level 2): %lu\n",
                     (unsigned long)KERNEL32$GetLastError());
    }
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

static void monitors(void)
{
    DWORD need = 0, count = 0, i;
    LPBYTE buf = NULL;
    MONITOR_INFO_2A *mi;

    WINSPOOL$EnumMonitorsA(NULL, 2, NULL, 0, &need, &count);
    if (!need) return;
    buf = (LPBYTE)KERNEL32$VirtualAlloc(NULL, need, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_READWRITE);
    if (!buf) return;
    if (WINSPOOL$EnumMonitorsA(NULL, 2, buf, need, &need, &count)) {
        mi = (MONITOR_INFO_2A *)buf;
        for (i = 0; i < count; i++) {
            BeaconPrintf(CALLBACK_OUTPUT, "  [monitor] %s  (%s)\n",
                         mi[i].pName ? mi[i].pName : "-",
                         mi[i].pEnvironment ? mi[i].pEnvironment : "-");
            note_path("monitor", mi[i].pName, mi[i].pDLLName);
        }
    }
    KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
}

void go(char *args, int alen)
{
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ printer drivers ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "\n[drivers]\n");
    drivers();
    BeaconPrintf(CALLBACK_OUTPUT, "\n[monitors]\n");
    monitors();
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] a driver/monitor DLL writable by a low-privileged user "
                 "can be swapped and then loaded by the spooler\n");
}
