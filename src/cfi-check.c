/*
 * bof-cfi-check
 *
 * Report the exploit-mitigation policies applied to the current process:
 * CFG/XFG, ACG (dynamic code), CIG (signature), child-process, extension
 * point, image-load, system-call filtering, ROP mitigations, ASLR/DEP and
 * user-mode shadow stack (CET).
 *
 * Read-only.  This is what an injected payload actually has to work under,
 * which is often different from the system-wide defaults.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static int q(HANDLE proc, PROCESS_MITIGATION_POLICY pol, void *buf, SIZE_T len)
{
    bof_memzero(buf, (unsigned int)len);
    return KERNEL32$GetProcessMitigationPolicy(proc, (int)pol, buf, len) ? 1 : 0;
}

static void line(const char *name, int ok, DWORD flags, const char *detail)
{
    if (!ok) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s <unsupported>\n", name);
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "  %-24s %s%s\n", name,
                 flags ? "ENABLED " : "off     ", detail ? detail : "");
}

void go(char *args, int alen)
{
    HANDLE proc = KERNEL32$GetCurrentProcess();
    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY cfg;
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY acg;
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY cig;
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img;
    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY syscall;
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext;
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY child;
    PROCESS_MITIGATION_PAYLOAD_RESTRICTION_POLICY rop;
    PROCESS_MITIGATION_ASLR_POLICY aslr;
    PROCESS_MITIGATION_DEP_POLICY dep;
    PROCESS_MITIGATION_SEHOP_POLICY sehop;
    PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY cet;
    int ok;

    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ process mitigation policy ================\n");

    ok = q(proc, ProcessControlFlowGuardPolicy, &cfg, sizeof(cfg));
    if (ok) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-24s %s%s%s\n", "CFG / XFG",
                     cfg.EnableControlFlowGuard ? "ENABLED " : "off     ",
                     cfg.EnableExportSuppression ? "export-suppress " : "",
                     cfg.StrictMode ? "strict" : "");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s <unsupported>\n", "CFG / XFG");
    }

    ok = q(proc, ProcessDynamicCodePolicy, &acg, sizeof(acg));
    line("ACG (no dynamic code)", ok, acg.ProhibitDynamicCode,
         acg.AllowThreadOptOut ? "(thread opt-out allowed)" : "");

    ok = q(proc, ProcessSignaturePolicy, &cig, sizeof(cig));
    if (ok) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s %s%s\n", "CIG (signature)",
                     (cig.MicrosoftSignedOnly || cig.StoreSignedOnly) ?
                     "ENABLED " : "off     ",
                     cig.MicrosoftSignedOnly ? "Microsoft-only" :
                     cig.StoreSignedOnly ? "Store-only" : "");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s <unsupported>\n", "CIG (signature)");
    }

    ok = q(proc, ProcessImageLoadPolicy, &img, sizeof(img));
    line("image load", ok, img.Flags,
         img.NoRemoteImages ? "no-remote " : "");

    ok = q(proc, ProcessSystemCallDisablePolicy, &syscall, sizeof(syscall));
    line("Win32k syscall disable", ok, syscall.DisallowWin32kSystemCalls, "");

    ok = q(proc, ProcessExtensionPointDisablePolicy, &ext, sizeof(ext));
    line("extension point disable", ok, ext.DisableExtensionPoints, "");

    ok = q(proc, ProcessChildProcessPolicy, &child, sizeof(child));
    line("child process block", ok, child.NoChildProcessCreation, "");

    ok = q(proc, ProcessPayloadRestrictionPolicy, &rop, sizeof(rop));
    if (ok) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-24s EAF=%d IAF=%d ROP-pivot=%d ROP-caller=%d ROP-sim=%d\n",
                     "payload restrictions",
                     rop.EnableExportAddressFilter,
                     rop.EnableImportAddressFilter,
                     rop.EnableRopStackPivot,
                     rop.EnableRopCallerCheck,
                     rop.EnableRopSimExec);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s <unsupported>\n",
                     "payload restrictions");
    }

    ok = q(proc, ProcessASLRPolicy, &aslr, sizeof(aslr));
    if (ok) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-24s bottom-up=%d high-entropy=%d force-relocate=%d "
                     "no-stripped=%d\n", "ASLR",
                     aslr.EnableBottomUpRandomization,
                     aslr.EnableHighEntropy,
                     aslr.EnableForceRelocateImages,
                     aslr.DisallowStrippedImages);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s <unsupported>\n", "ASLR");
    }

    ok = q(proc, ProcessDEPPolicy, &dep, sizeof(dep));
    line("DEP", ok, dep.Enable, dep.Permanent ? "(permanent)" : "");

    ok = q(proc, ProcessSEHOPPolicy, &sehop, sizeof(sehop));
    line("SEHOP", ok, sehop.EnableSehop, "");

    ok = q(proc, ProcessUserShadowStackPolicy, &cet, sizeof(cet));
    if (ok) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-24s %s%s%s\n", "user shadow stack (CET)",
                     cet.EnableUserShadowStack ? "ENABLED " : "off     ",
                     cet.AuditUserShadowStack ? "audit " : "",
                     cet.EnableUserShadowStackStrictMode ? "strict" : "");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s <unsupported>\n",
                     "user shadow stack (CET)");
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] an enabled mitigation is only as strong as the module "
                 "that enforces it; check compatibility before assuming "
                 "shellcode/injection will work\n");
}
