/*
 * bof-shadowstack-check
 *
 * Report whether Intel CET user-mode shadow stack is enabled for the current
 * process.  Operators can use this before choosing an injection or
 * return-oriented technique: CET terminates control-flow that does not match
 * the shadow stack.
 *
 * Uses GetProcessMitigationPolicy(ProcessUserShadowStackPolicy), available on
 * Windows 10 2004+ and Windows 11.  Older systems return an error, which is
 * reported as "not configured" rather than treated as a failure.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define BOF_PROCESS_USER_SHADOW_STACK_POLICY 12

typedef union {
    DWORD Flags;
    struct {
        DWORD EnableUserShadowStack : 1;
        DWORD AuditUserShadowStack  : 1;
        DWORD SetContextIpValidation : 1;
        DWORD BlockNonCetBinaries   : 1;
        DWORD Reserved              : 28;
    };
} BOF_CET_POLICY;

void go(char *args, int alen)
{
    BOF_CET_POLICY p;
    SYSTEM_INFO si;
    DWORD err;

    (void)args; (void)alen;
    bof_memzero(&p, sizeof(p));
    bof_memzero(&si, sizeof(si));

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ CET / shadow stack status ================\n");

    KERNEL32$GetSystemInfo(&si);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] processor architecture: %u\n",
                 (unsigned)si.wProcessorArchitecture);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] processors: %lu\n",
                 (unsigned long)si.dwNumberOfProcessors);

    if (KERNEL32$GetProcessMitigationPolicy(KERNEL32$GetCurrentProcess(),
            BOF_PROCESS_USER_SHADOW_STACK_POLICY, &p, sizeof(p))) {
        BeaconPrintf(CALLBACK_OUTPUT, "  EnableUserShadowStack   : %s\n",
                     p.EnableUserShadowStack ? "ON" : "off");
        BeaconPrintf(CALLBACK_OUTPUT, "  AuditUserShadowStack    : %s\n",
                     p.AuditUserShadowStack ? "ON (audit only)" : "off");
        BeaconPrintf(CALLBACK_OUTPUT, "  SetContextIpValidation  : %s\n",
                     p.SetContextIpValidation ? "ON" : "off");
        BeaconPrintf(CALLBACK_OUTPUT, "  BlockNonCetBinaries     : %s\n",
                     p.BlockNonCetBinaries ? "ON" : "off");
        if (p.EnableUserShadowStack) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "\n[!] shadow stack is ACTIVE: return-address overwrites and\n");
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    ROP-style injection are likely to crash this process.\n");
        } else if (p.AuditUserShadowStack) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "\n[*] audit mode: violations are logged but not blocked\n");
        } else {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "\n[+] shadow stack is not enabled for this process\n");
        }
    } else {
        err = KERNEL32$GetLastError();
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  GetProcessMitigationPolicy: %lu (0x%08lx)\n",
                     (unsigned long)err, (unsigned long)err);
        if (err == ERROR_INVALID_PARAMETER || err == ERROR_NOT_SUPPORTED) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "[*] this Windows build does not expose the CET policy;\n");
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    treat shadow stack as unavailable/off by default\n");
        } else {
            bof_error_win32("GetProcessMitigationPolicy", err,
                            "cannot read the process mitigation policy");
        }
    }
}
