/*
 * bof-secpackages
 *
 * EnumerateSecurityPackagesA: name, comment, capability flags, version and
 * token limits for every SSPI package loaded in this process.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static void flags_str(ULONG f, char *out, int outsz)
{
    struct { ULONG bit; const char *name; } map[] = {
        { 0x00000001, "INTEGRITY" }, { 0x00000002, "PRIVACY" },
        { 0x00000004, "TOKEN_ONLY" }, { 0x00000008, "DATAGRAM" },
        { 0x00000010, "CONNECTION" }, { 0x00000020, "MULTI_REQUIRED" },
        { 0x00000040, "CLIENT_ONLY" }, { 0x00000080, "SERVER_ONLY" },
        { 0x00000100, "MULTI_USED" }, { 0x00000400, "EXTENDED_ERROR" },
        { 0x00000800, "IMPERSONATION" }, { 0x00001000, "ACCEPT_WIN32_NAME" },
        { 0x00002000, "STREAM" }, { 0x00004000, "NEGOTIABLE" },
        { 0x00008000, "GSS_COMPATIBLE" }, { 0x00010000, "LOGON" },
        { 0x00020000, "ASCII" }, { 0x00040000, "RESTRICTED_TOKENS" },
        { 0x00080000, "NEGOTIABLE2" }, { 0x00100000, "APPCONTAINER_PASSTHROUGH" },
        { 0x00200000, "APPCONTAINER_RESTRICTED" }, { 0x00400000, "REMOTE_CRED" },
        { 0x00800000, "LOCAL_ONLY" }
    };
    int i, first = 1;
    out[0] = 0;
    for (i = 0; i < (int)(sizeof(map) / sizeof(map[0])); i++) {
        if (f & map[i].bit) {
            if (!first) bof_strncat(out, "|", outsz - bof_strlen(out) - 1);
            bof_strncat(out, map[i].name, outsz - bof_strlen(out) - 1);
            first = 0;
        }
    }
    if (first) bof_strncpy(out, "-", outsz);
}

void go(char *args, int alen)
{
    ULONG count = 0, i;
    PSecPkgInfoA pkgs = NULL;
    SECURITY_STATUS st;

    (void)args; (void)alen;

    st = SECUR32$EnumerateSecurityPackagesA(&count, &pkgs);
    if (st != SEC_E_OK || !pkgs) {
        BeaconPrintf(CALLBACK_ERROR,
                     "[-] EnumerateSecurityPackages failed\n"
                     "    SSPI status : 0x%08lx\n"
                     "    hint        : SSPI may be uninitialised in this process\n",
                     (unsigned long)st);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ SSPI security packages ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "  %-24s %-8s %-10s %s\n",
                 "Name", "Version", "MaxToken", "Comment");
    for (i = 0; i < count; i++) {
        PSecPkgInfoA p = &pkgs[i];
        char flags[512];
        flags_str(p->fCapabilities, flags, sizeof(flags));
        BeaconPrintf(CALLBACK_OUTPUT, "  %-24s %lu.%lu      %-10lu %s\n",
                     p->Name ? p->Name : "?",
                     (unsigned long)(p->wVersion >> 8),
                     (unsigned long)(p->wVersion & 0xff),
                     (unsigned long)p->cbMaxToken,
                     p->Comment ? p->Comment : "");
        BeaconPrintf(CALLBACK_OUTPUT, "    caps: 0x%08lx  %s\n",
                     (unsigned long)p->fCapabilities, flags);
        BeaconPrintf(CALLBACK_OUTPUT, "    rpc : %u\n", (unsigned)p->wRPCID);
    }
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %lu package(s)\n",
                 (unsigned long)count);
    SECUR32$FreeContextBuffer(pkgs);
}
