/*
 * session-view - detailed Terminal Services session inventory.
 *
 * For every WTS session this reports the connection state, user/domain,
 * station name, client name/address, protocol, remote flag, logon time,
 * idle time, connect/disconnect/last-input times and, where it can be
 * matched, the LSA logon session LUID.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define MAX_LSA_SESSIONS 256

static PSECURITY_LOGON_SESSION_DATA g_lsa[MAX_LSA_SESSIONS];
static int g_lsa_count;
static int g_lsa_used[MAX_LSA_SESSIONS];

static const char *state_name(WTS_CONNECTSTATE_CLASS s)
{
    switch (s) {
    case WTSActive:       return "Active";
    case WTSConnected:    return "Connected";
    case WTSConnectQuery: return "ConnectQuery";
    case WTSShadow:       return "Shadow";
    case WTSDisconnected: return "Disconnected";
    case WTSIdle:         return "Idle";
    case WTSListen:       return "Listen";
    case WTSReset:        return "Reset";
    case WTSDown:         return "Down";
    case WTSInit:         return "Init";
    }
    return "?";
}

static const char *protocol_name(DWORD p)
{
    switch (p) {
    case WTS_PROTOCOL_TYPE_CONSOLE: return "Console";
    case WTS_PROTOCOL_TYPE_ICA:     return "ICA";
    case WTS_PROTOCOL_TYPE_RDP:     return "RDP";
    }
    return "Unknown";
}

static const char *logon_type_name(ULONG t)
{
    switch (t) {
    case 2:  return "Interactive";
    case 3:  return "Network";
    case 4:  return "Batch";
    case 5:  return "Service";
    case 7:  return "Unlock";
    case 8:  return "NetworkCleartext";
    case 9:  return "NewCredentials";
    case 10: return "RemoteInteractive";
    case 11: return "CachedInteractive";
    case 12: return "CachedRemoteInteractive";
    case 13: return "CachedUnlock";
    }
    return "?";
}

static int wts_get_str(DWORD sid, WTS_INFO_CLASS cls, char *out, int outsz)
{
    LPSTR buf = NULL;
    DWORD len = 0;
    int ok = 0;

    if (!out || outsz <= 0) return 0;
    out[0] = 0;
    if (WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE, sid,
                                             cls, &buf, &len) && buf) {
        bof_strncpy(out, buf, outsz);
        ok = 1;
    }
    if (buf) WTSAPI32$WTSFreeMemory(buf);
    return ok;
}

static int wts_get_dword(DWORD sid, WTS_INFO_CLASS cls, DWORD *out)
{
    LPSTR buf = NULL;
    DWORD len = 0;
    int ok = 0;

    *out = 0;
    if (WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE, sid,
                                             cls, &buf, &len) && buf && len >= 4) {
        *out = *(DWORD *)buf;
        ok = 1;
    }
    if (buf) WTSAPI32$WTSFreeMemory(buf);
    return ok;
}

/* WTSClientProtocolType is returned as a USHORT. */
static int wts_get_word(DWORD sid, WTS_INFO_CLASS cls, DWORD *out)
{
    LPSTR buf = NULL;
    DWORD len = 0;
    int ok = 0;

    *out = 0;
    if (WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE, sid,
                                             cls, &buf, &len) && buf && len >= 2) {
        *out = (DWORD)(*(USHORT *)buf);
        ok = 1;
    }
    if (buf) WTSAPI32$WTSFreeMemory(buf);
    return ok;
}

static int wts_get_i64(DWORD sid, WTS_INFO_CLASS cls, long long *out)
{
    LPSTR buf = NULL;
    DWORD len = 0;
    int ok = 0;

    *out = 0;
    if (WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE, sid,
                                             cls, &buf, &len) && buf && len >= 8) {
        *out = (long long)(*(LARGE_INTEGER *)buf).QuadPart;
        ok = 1;
    }
    if (buf) WTSAPI32$WTSFreeMemory(buf);
    return ok;
}

static void fmt_duration(long long ticks, char *out, int outsz)
{
    unsigned long long secs, h, m, s;
    if (ticks <= 0) { bof_strncpy(out, "-", outsz); return; }
    secs = (unsigned long long)(ticks / 10000000LL);
    h = secs / 3600; secs %= 3600;
    m = secs / 60;   s = secs % 60;
    bof_snprintf(out, outsz, "%lluh %llum %llus", h, m, s);
}

static void fmt_ft(long long ticks, char *out, int outsz)
{
    if (ticks <= 0) { bof_strncpy(out, "-", outsz); return; }
    bof_ft_str((unsigned long long)ticks, out, outsz);
}

static void lsa_to_a(const LSA_UNICODE_STRING *s, char *out, int outsz)
{
    int n;
    out[0] = 0;
    if (!s || !s->Buffer || s->Length == 0 || outsz <= 0) return;
    n = (int)(s->Length / sizeof(wchar_t));
    if (n > outsz - 1) n = outsz - 1;
    if (KERNEL32$WideCharToMultiByte(CP_UTF8, 0, s->Buffer, n, out, outsz - 1,
                                     NULL, NULL) <= 0)
        out[0] = 0;
    out[n] = 0;
}

static void client_address(LPSTR buf, DWORD len, char *out, int outsz)
{
    WTS_CLIENT_ADDRESS *ca = (WTS_CLIENT_ADDRESS *)buf;
    out[0] = 0;
    if (!buf || len < sizeof(WTS_CLIENT_ADDRESS)) return;

    if (ca->AddressFamily == AF_INET) {
        bof_snprintf(out, outsz, "%u.%u.%u.%u",
                     ca->Address[2], ca->Address[3],
                     ca->Address[4], ca->Address[5]);
    } else if (ca->AddressFamily == AF_INET6) {
        int i;
        char *p = out;
        int left = outsz;
        for (i = 0; i < 8 && left > 5; i++) {
            int n = bof_snprintf(p, left, "%s%x",
                                 i ? ":" : "",
                                 (unsigned int)((ca->Address[2 + i * 2] << 8) |
                                                ca->Address[3 + i * 2]));
            if (n <= 0) break;
            p += n; left -= n;
        }
    } else {
        bof_snprintf(out, outsz, "family=%lu", (unsigned long)ca->AddressFamily);
    }
}

/* Pick the LSA logon session that best matches a WTS session. */
static int match_lsa(const char *user, const char *domain, long long wts_logon)
{
    int i, best = -1;
    long long best_delta = 0;
    int have_delta = 0;

    if (!user || !user[0]) return -1;
    for (i = 0; i < g_lsa_count; i++) {
        char lu[128], ld[128];
        long long delta;
        lsa_to_a(&g_lsa[i]->UserName, lu, sizeof(lu));
        lsa_to_a(&g_lsa[i]->LogonDomain, ld, sizeof(ld));
        if (bof_stricmp(lu, user) != 0) continue;
        if (domain && domain[0] && ld[0] && bof_stricmp(ld, domain) != 0)
            continue;

        delta = g_lsa[i]->LogonTime.QuadPart - wts_logon;
        if (delta < 0) delta = -delta;
        if (!have_delta || delta < best_delta) {
            best = i;
            best_delta = delta;
            have_delta = 1;
        }
    }
    return best;
}

void go(char *args, int alen)
{
    PWTS_SESSION_INFOA info = NULL;
    DWORD count = 0, i;
    PLUID llist = NULL;
    ULONG lcount = 0;
    NTSTATUS st;

    (void)args; (void)alen;

    st = SECUR32$LsaEnumerateLogonSessions(&lcount, &llist);
    if (st == 0 && llist) {
        ULONG j;
        for (j = 0; j < lcount && g_lsa_count < MAX_LSA_SESSIONS; j++) {
            PSECURITY_LOGON_SESSION_DATA data = NULL;
            if (SECUR32$LsaGetLogonSessionData(&llist[j], &data) == 0 && data)
                g_lsa[g_lsa_count++] = data;
        }
        SECUR32$LsaFreeReturnBuffer(llist);
    }

    if (!WTSAPI32$WTSEnumerateSessionsA(WTS_CURRENT_SERVER_HANDLE, 0, 1,
                                        &info, &count)) {
        BeaconPrintf(CALLBACK_ERROR,
                     "session-view: WTSEnumerateSessions failed: %lu\n",
                     (unsigned long)KERNEL32$GetLastError());
        goto cleanup;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Terminal Services sessions (%lu)\n", (unsigned long)count);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] LSA logon sessions available for LUID matching: %d\n",
                 g_lsa_count);

    for (i = 0; i < count; i++) {
        DWORD sid = info[i].SessionId;
        char user[128], domain[128], station[128], client[128], addr[128];
        char logon[32], connect[32], disconnect[32], lastinput[32], idle[32];
        char who[300];
        DWORD state = 0, protocol = 0, remote = 0;
        long long ltime = 0, ctime = 0, dtime = 0, itime = 0, idle_ticks = 0;
        int lsa_idx;

        wts_get_str(sid, WTSUserName, user, sizeof(user));
        wts_get_str(sid, WTSDomainName, domain, sizeof(domain));
        wts_get_str(sid, WTSWinStationName, station, sizeof(station));
        wts_get_str(sid, WTSClientName, client, sizeof(client));
        wts_get_dword(sid, WTSConnectState, &state);
        wts_get_word(sid, WTSClientProtocolType, &protocol);
        wts_get_dword(sid, WTSIsRemoteSession, &remote);
        wts_get_i64(sid, WTSLogonTime, &ltime);
        wts_get_i64(sid, WTSIdleTime, &idle_ticks);

        {
            LPSTR buf = NULL;
            DWORD len = 0;
            if (WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE,
                    sid, WTSSessionInfoEx, &buf, &len) && buf) {
                WTSINFOEXA *ex = (WTSINFOEXA *)buf;
                if (ex->Level == 1 &&
                    len >= sizeof(DWORD) + sizeof(WTSINFOEX_LEVEL1_A)) {
                    WTSINFOEX_LEVEL1_A *l1 = &ex->Data.WTSInfoExLevel1;
                    if (ltime <= 0) ltime = l1->LogonTime.QuadPart;
                    ctime = l1->ConnectTime.QuadPart;
                    dtime = l1->DisconnectTime.QuadPart;
                    itime = l1->LastInputTime.QuadPart;
                }
                WTSAPI32$WTSFreeMemory(buf);
            }
        }

        {
            LPSTR buf = NULL;
            DWORD len = 0;
            addr[0] = 0;
            if (WTSAPI32$WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE,
                    sid, WTSClientAddress, &buf, &len) && buf) {
                client_address(buf, len, addr, sizeof(addr));
                WTSAPI32$WTSFreeMemory(buf);
            }
        }

        if (!user[0]) bof_strncpy(who, "-", sizeof(who));
        else if (domain[0]) bof_snprintf(who, sizeof(who), "%s\\%s", domain, user);
        else bof_strncpy(who, user, sizeof(who));

        lsa_idx = match_lsa(user, domain, ltime);
        if (lsa_idx >= 0) g_lsa_used[lsa_idx] = 1;

        fmt_ft(ltime, logon, sizeof(logon));
        fmt_ft(ctime, connect, sizeof(connect));
        fmt_ft(dtime, disconnect, sizeof(disconnect));
        fmt_ft(itime, lastinput, sizeof(lastinput));
        fmt_duration(idle_ticks, idle, sizeof(idle));

        BeaconPrintf(CALLBACK_OUTPUT,
                     "\nSession %-4lu state=%-12s user=%s\n",
                     (unsigned long)sid, state_name((WTS_CONNECTSTATE_CLASS)state),
                     who);
        if (lsa_idx >= 0) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  LUID          : %08lx-%08lx  (%s)\n",
                         (unsigned long)g_lsa[lsa_idx]->LogonId.HighPart,
                         (unsigned long)g_lsa[lsa_idx]->LogonId.LowPart,
                         logon_type_name(g_lsa[lsa_idx]->LogonType));
        } else {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  LUID          : not matched to an LSA logon session\n");
        }
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  Station       : %s\n", station[0] ? station : "-");
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  Remote        : %s   Protocol: %s\n",
                     remote ? "yes" : "no", protocol_name(protocol));
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  Client        : %s   Address: %s\n",
                     client[0] ? client : "-", addr[0] ? addr : "-");
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  Logon         : %s   Idle: %s\n", logon, idle);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  Connect       : %s   Disconnect: %s\n", connect, disconnect);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  Last input    : %s\n", lastinput);
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] Other interactive/remote LSA logon sessions\n");
    {
        int shown = 0, k;
        for (k = 0; k < g_lsa_count && shown < 32; k++) {
            SECURITY_LOGON_SESSION_DATA *d = g_lsa[k];
            ULONG t = d->LogonType;
            char user[128], domain[128], logon[32];
            if (g_lsa_used[k]) continue;
            if (t != 2 && t != 7 && t != 10 && t != 11 && t != 12 && t != 13)
                continue;
            lsa_to_a(&d->UserName, user, sizeof(user));
            lsa_to_a(&d->LogonDomain, domain, sizeof(domain));
            fmt_ft(d->LogonTime.QuadPart, logon, sizeof(logon));
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %08lx-%08lx  %-20s %s\\%s  logon=%s\n",
                         (unsigned long)d->LogonId.HighPart,
                         (unsigned long)d->LogonId.LowPart,
                         logon_type_name(t),
                         domain[0] ? domain : "-", user[0] ? user : "-",
                         logon);
            shown++;
        }
        if (!shown)
            BeaconPrintf(CALLBACK_OUTPUT, "  (none unmatched)\n");
    }

    WTSAPI32$WTSFreeMemory(info);
    info = NULL;

cleanup:
    {
        int k;
        for (k = 0; k < g_lsa_count; k++)
            SECUR32$LsaFreeReturnBuffer(g_lsa[k]);
        g_lsa_count = 0;
    }
    if (info) WTSAPI32$WTSFreeMemory(info);
}
