/*
 * bof-tokenlist
 *
 * Enumerate every process token and print the unique combinations of
 * user SID, integrity level, session and logon session.  Tokens are opened
 * with TOKEN_QUERY only; no duplication or impersonation is performed.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "tokenhelpers.h"
#include "prochunt.h"

#define MAX_TOK 192
#define MAX_PID_PER 8

typedef struct {
    char  sid[128];
    char  name[256];
    char  integ[16];
    int   elevated;
    DWORD session;
    LONGLONG authid;
    DWORD pids[MAX_PID_PER];
    int   npids;
} tok_entry;

static tok_entry *g_tok;
static int g_count, g_seen;

static int same_token(const tok_entry *a, const char *sid, const char *integ,
                      DWORD session, LONGLONG authid)
{
    return bof_stricmp(a->sid, sid) == 0 &&
           bof_stricmp(a->integ, integ) == 0 &&
           a->session == session && a->authid == authid;
}

static int proc_cb(const bof_proc_entry *pe, void *ctx)
{
    HANDLE hp, tok = NULL;
    char sid[128], name[256];
    const char *integ;
    TOKEN_STATISTICS ts;
    DWORD need = 0, session = 0;
    int i, el;

    (void)ctx;
    if (pe->pid == 0 || pe->pid == 4 || g_count >= MAX_TOK) return 0;

    hp = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe->pid);
    if (!hp) return 0;
    if (!ADVAPI32$OpenProcessToken(hp, TOKEN_QUERY, &tok)) {
        KERNEL32$CloseHandle(hp);
        return 0;
    }
    g_seen++;

    if (bof_token_sid(tok, sid, sizeof(sid)) != 0) {
        KERNEL32$CloseHandle(tok);
        KERNEL32$CloseHandle(hp);
        return 0;
    }
    if (bof_token_name(tok, name, sizeof(name)) != 0)
        bof_strcpy(name, "?");
    integ = bof_integrity_name(tok);
    el = bof_token_elevated(tok);

    bof_memzero(&ts, sizeof(ts));
    if (!ADVAPI32$GetTokenInformation(tok, TokenStatistics, &ts, sizeof(ts), &need))
        bof_memzero(&ts, sizeof(ts));
    ADVAPI32$GetTokenInformation(tok, TokenSessionId, &session, sizeof(session), &need);

    for (i = 0; i < g_count; i++) {
        if (same_token(&g_tok[i], sid, integ, session,
                       (LONGLONG)ts.AuthenticationId.LowPart |
                       ((LONGLONG)ts.AuthenticationId.HighPart << 32)))
            break;
    }
    if (i == g_count) {
        bof_strncpy(g_tok[i].sid, sid, sizeof(g_tok[i].sid));
        bof_strncpy(g_tok[i].name, name, sizeof(g_tok[i].name));
        bof_strncpy(g_tok[i].integ, integ, sizeof(g_tok[i].integ));
        g_tok[i].elevated = el;
        g_tok[i].session = session;
        g_tok[i].authid = (LONGLONG)ts.AuthenticationId.LowPart |
                          ((LONGLONG)ts.AuthenticationId.HighPart << 32);
        g_tok[i].npids = 0;
        g_count++;
    }
    if (g_tok[i].npids < MAX_PID_PER) {
        int dup = 0, j;
        for (j = 0; j < g_tok[i].npids; j++)
            if (g_tok[i].pids[j] == pe->pid) dup = 1;
        if (!dup) g_tok[i].pids[g_tok[i].npids++] = pe->pid;
    }

    KERNEL32$CloseHandle(tok);
    KERNEL32$CloseHandle(hp);
    return 0;
}

void go(char *args, int alen)
{
    int i, j;
    (void)args; (void)alen;

    g_tok = (tok_entry *)KERNEL32$VirtualAlloc(NULL,
                sizeof(tok_entry) * MAX_TOK, MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE);
    if (!g_tok) {
        bof_error_win32("VirtualAlloc(token table)", ERROR_NOT_ENOUGH_MEMORY,
                        "cannot allocate the dedup table");
        return;
    }
    g_count = 0;
    g_seen = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "================ Process tokens ================\n");
    if (bof_enum_processes(proc_cb, NULL) != 0) {
        bof_error_text("process enumeration", "NtQuerySystemInformation failed");
        KERNEL32$VirtualFree(g_tok, 0, MEM_RELEASE);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "%-40s %-10s %-4s %-4s %-6s %s\n",
                 "USER", "INTEGRITY", "ELEV", "SESS", "PIDS", "SID");
    for (i = 0; i < g_count; i++) {
        char pids[128];
        pids[0] = 0;
        for (j = 0; j < g_tok[i].npids; j++) {
            char num[16];
            bof_itoa(g_tok[i].pids[j], num);
            if (j) bof_strncat(pids, ",", sizeof(pids) - bof_strlen(pids) - 1);
            bof_strncat(pids, num, sizeof(pids) - bof_strlen(pids) - 1);
        }
        BeaconPrintf(CALLBACK_OUTPUT, "%-40s %-10s %-4s %-4lu %-6s %s\n",
                     g_tok[i].name, g_tok[i].integ,
                     g_tok[i].elevated == 1 ? "yes" :
                     (g_tok[i].elevated == 0 ? "no" : "?"),
                     (unsigned long)g_tok[i].session, pids, g_tok[i].sid);
    }
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d unique token(s) from %d readable process token(s)\n",
                 g_count, g_seen);

    KERNEL32$VirtualFree(g_tok, 0, MEM_RELEASE);
    g_tok = NULL;
}
