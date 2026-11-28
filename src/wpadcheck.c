/*
 * bof-wpadcheck [url]
 *
 * Show the current user's IE/WinHTTP proxy configuration and resolve an
 * arbitrary URL through WPAD (DHCP/DNS auto-discovery).  A proxy result here
 * is the precondition for WPAD poisoning.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static const char *access_type(DWORD t)
{
    switch (t) {
    case WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: return "DEFAULT";
    case WINHTTP_ACCESS_TYPE_NO_PROXY:      return "NO_PROXY";
    case WINHTTP_ACCESS_TYPE_NAMED_PROXY:   return "NAMED_PROXY";
    case WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: return "AUTOMATIC";
    }
    return "?";
}

void go(char *args, int alen)
{
    datap parser;
    char *url;
    int ulen;
    wchar_t wurl[2048];
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie;
    WINHTTP_AUTOPROXY_OPTIONS opts;
    WINHTTP_PROXY_INFO info;

    BeaconDataParse(&parser, args, alen);
    url = BeaconDataExtract(&parser, &ulen);
    if (!url || !url[0]) url = "http://www.example.com/";
    bof_a2w(url, wurl, 2048);

    BeaconPrintf(CALLBACK_OUTPUT, "================ WPAD / proxy check ================\n");
    bof_memzero(&ie, sizeof(ie));
    if (WINHTTP$WinHttpGetIEProxyConfigForCurrentUser(&ie)) {
        BeaconPrintf(CALLBACK_OUTPUT, "[IE/WinHTTP configuration]\n");
        BeaconPrintf(CALLBACK_OUTPUT, "  auto-detect : %s\n",
                     ie.fAutoDetect ? "YES" : "no");
        BeaconPrintf(CALLBACK_OUTPUT, "  PAC URL     : %s\n",
                     ie.lpszAutoConfigUrl ? "present" : "-");
        if (ie.lpszAutoConfigUrl)
            BeaconPrintf(CALLBACK_OUTPUT, "  PAC         : %ls\n",
                         ie.lpszAutoConfigUrl);
        BeaconPrintf(CALLBACK_OUTPUT, "  proxy       : %s\n",
                     ie.lpszProxy ? "configured" : "-");
        if (ie.lpszProxy)
            BeaconPrintf(CALLBACK_OUTPUT, "  proxy value : %ls\n", ie.lpszProxy);
        BeaconPrintf(CALLBACK_OUTPUT, "  bypass      : %ls\n",
                     ie.lpszProxyBypass ? ie.lpszProxyBypass : L"-");
    } else {
        bof_error_win32("WinHttpGetIEProxyConfigForCurrentUser",
                        KERNEL32$GetLastError(),
                        "no per-user proxy configuration is available");
    }

    bof_memzero(&opts, sizeof(opts));
    bof_memzero(&info, sizeof(info));
    opts.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
    opts.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP |
                             WINHTTP_AUTO_DETECT_TYPE_DNS_A;
    opts.fAutoLogonIfChallenged = TRUE;
    if (ie.fAutoDetect && ie.lpszAutoConfigUrl)
        opts.lpszAutoConfigUrl = ie.lpszAutoConfigUrl;

    BeaconPrintf(CALLBACK_OUTPUT, "\n[WPAD resolution] %s\n", url);
    if (WINHTTP$WinHttpGetProxyForUrl(NULL, wurl, &opts, &info)) {
        BeaconPrintf(CALLBACK_OUTPUT, "  result type : %s\n",
                     access_type(info.dwAccessType));
        BeaconPrintf(CALLBACK_OUTPUT, "  proxy       : %ls\n",
                     info.lpszProxy ? info.lpszProxy : L"-");
        BeaconPrintf(CALLBACK_OUTPUT, "  bypass      : %ls\n",
                     info.lpszProxyBypass ? info.lpszProxyBypass : L"-");
        WINHTTP$WinHttpFreeProxyResult(&info);
    } else {
        bof_error_win32("WinHttpGetProxyForUrl", KERNEL32$GetLastError(),
                        "WPAD may be disabled or no proxy configuration was found");
        bof_error_context("url", url);
    }

    if (ie.lpszAutoConfigUrl) KERNEL32$GlobalFree(ie.lpszAutoConfigUrl);
    if (ie.lpszProxy) KERNEL32$GlobalFree(ie.lpszProxy);
    if (ie.lpszProxyBypass) KERNEL32$GlobalFree(ie.lpszProxyBypass);
}
