/*
 * bof-exchangeprivesc
 *
 * Check the local Exchange build against the fixes for ProxyLogon
 * (CVE-2021-26855/26857/26858/27065), then look for the ECP/Autodiscover
 * virtual directories that the SSRF chain uses.
 *
 * This is an exposure indicator, not an exploit: use it to decide whether a
 * server needs a careful ProxyLogon check with the appropriate tooling.
 *
 * Read-only.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const char *SETUP = "SOFTWARE\\Microsoft\\Exchange Server\\v15\\Setup";

/* March 2021 security update builds. */
#define EX2013_FIXED 1497
#define EX2016_FIXED 2176
#define EX2019_FIXED 792

static void vdir(const char *path, const char *label)
{
    DWORD a = KERNEL32$GetFileAttributesA(path);
    BeaconPrintf(CALLBACK_OUTPUT, "  %-18s %s\n", label,
                 a == INVALID_FILE_ATTRIBUTES ? "absent" : "present");
}

void go(char *args, int alen)
{
    DWORD major = 0, minor = 0, build = 0, minor2 = 0;
    char install[1024] = "";
    int have = 0, branch = 0, fixed = 0;

    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ Exchange ProxyLogon check ================\n");

    have = (bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP, "MsiProductMajor", &major) == 0);
    bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP, "MsiProductMinor", &minor);
    bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP, "MsiBuildMajor", &build);
    bof_reg_dword(HKEY_LOCAL_MACHINE, SETUP, "MsiBuildMinor", &minor2);
    bof_reg_str(HKEY_LOCAL_MACHINE, SETUP, "InstallPath", install, sizeof(install));

    if (!have) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  no local Exchange v15 installation; run on a mailbox server\n");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "  build: %lu.%lu.%lu.%lu\n",
                 (unsigned long)major, (unsigned long)minor,
                 (unsigned long)build, (unsigned long)minor2);

    if (minor == 0) { branch = 2013; fixed = EX2013_FIXED; }
    else if (minor == 1) { branch = 2016; fixed = EX2016_FIXED; }
    else if (minor == 2) { branch = 2019; fixed = EX2019_FIXED; }
    else branch = 0;

    if (branch) {
        BeaconPrintf(CALLBACK_OUTPUT, "  branch: Exchange %d\n", branch);
        if (build < (DWORD)fixed) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  [!] build is below the March 2021 fix (%d.%d); "
                         "ProxyLogon exposure is possible\n", branch, fixed);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  build is at/above the %d fixed build (%d)\n",
                         branch, fixed);
        }
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  unknown Exchange branch\n");
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[virtual directories]\n");
    if (install[0]) {
        char p[1200];
        bof_strncpy(p, install, sizeof(p));
        bof_strncat(p, "ClientAccess\\ecp", sizeof(p) - bof_strlen(p) - 1);
        vdir(p, "ECP");
        bof_strncpy(p, install, sizeof(p));
        bof_strncat(p, "ClientAccess\\Autodiscover", sizeof(p) - bof_strlen(p) - 1);
        vdir(p, "Autodiscover");
        bof_strncpy(p, install, sizeof(p));
        bof_strncat(p, "ClientAccess\\owa", sizeof(p) - bof_strlen(p) - 1);
        vdir(p, "OWA");
        bof_strncpy(p, install, sizeof(p));
        bof_strncat(p, "ClientAccess\\mapi", sizeof(p) - bof_strlen(p) - 1);
        vdir(p, "MAPI/HTTP");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  install path unavailable\n");
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] a vulnerable build with ECP/Autodiscover exposed is the "
                 "precondition for the ProxyLogon SSRF chain\n");
}
