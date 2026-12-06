/*
 * AdaptixBOFKit - explicit-credential logon and run-as helpers.
 *
 * These helpers cover the two ways the "*-as" lateral commands accept a
 * username/password pair:
 *
 *   - run a command locally in that user's security context
 *     (CreateProcessWithLogonW, with LogonUser fallbacks for SYSTEM agents)
 *   - authenticate outbound SMB/RPC traffic as that user without touching
 *     the agent process token (LOGON32_LOGON_NEW_CREDENTIALS impersonation)
 *
 * Passwords are only used to build tokens and COAUTHIDENTITY blocks; callers
 * are responsible for wiping their own copies and must never print them.
 */
#ifndef ADAPTIX_CREDHELPERS_H
#define ADAPTIX_CREDHELPERS_H

#include "helpers.h"

#ifndef LOGON_WITH_PROFILE
#define LOGON_WITH_PROFILE 0x00000001
#endif

/* Enable a privilege on the agent process token.  Best effort: missing
 * privileges are ignored so the caller can try the next strategy. */
static inline void bof_cred_enable_priv(const char *name)
{
    HANDLE tok = NULL;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    if (!ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(),
                                   TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return;
    if (ADVAPI32$LookupPrivilegeValueA(NULL, name, &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ADVAPI32$AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    }
    KERNEL32$CloseHandle(tok);
}

/* Split "DOMAIN\user" or "user@domain" into a bare account and a domain.
 * When the input has no separator the domain is left empty. */
static inline void bof_cred_split_user(const char *in, char *user, int usersz,
                                       char *domain, int domainsz)
{
    const char *sep = NULL, *at = NULL, *p;
    int n;

    if (user && usersz > 0) user[0] = 0;
    if (domain && domainsz > 0) domain[0] = 0;
    if (!in || !in[0] || !user || usersz <= 0)
        return;

    for (p = in; *p; p++) {
        if (*p == '\\')
            sep = p;
        else if (*p == '@' && !at)
            at = p;
    }

    if (sep) {
        n = (int)(sep - in);
        if (domain && domainsz > 0) {
            if (n > domainsz - 1) n = domainsz - 1;
            bof_memcpy(domain, in, (unsigned int)n);
            domain[n] = 0;
        }
        bof_strncpy(user, sep + 1, usersz);
    } else if (at) {
        n = (int)(at - in);
        if (n > usersz - 1) n = usersz - 1;
        bof_memcpy(user, in, (unsigned int)n);
        user[n] = 0;
        if (domain && domainsz > 0)
            bof_strncpy(domain, at + 1, domainsz);
    } else {
        bof_strncpy(user, in, usersz);
    }
}

/* LogonUserA wrapper.  `type` is LOGON32_LOGON_INTERACTIVE for local
 * execution or LOGON32_LOGON_NEW_CREDENTIALS for network-only auth. */
static inline int bof_cred_logon(const char *user, const char *pass,
                                 const char *domain, DWORD type, HANDLE *out)
{
    *out = NULL;
    if (!ADVAPI32$LogonUserA(user,
                             (domain && domain[0]) ? domain : NULL,
                             pass, type, LOGON32_PROVIDER_DEFAULT, out))
        return -1;
    return 0;
}

/* Start a process locally as the supplied user.
 * Returns 0 and sets *pid_out on success, -1 on failure (after printing the
 * error chain).  Does not wait for the process. */
static inline int bof_cred_run_local(const char *user, const char *pass,
                                     const char *domain, const char *cmdline,
                                     DWORD *pid_out)
{
    wchar_t wuser[256], wdomain[256], wpass[256], wcmd[2048];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE tok = NULL, primary = NULL;
    DWORD e1 = 0, e2 = 0, e3 = 0;
    int rc = -1;

    if (pid_out) *pid_out = 0;
    if (bof_a2w(user, wuser, 256) <= 0 ||
        bof_a2w(pass, wpass, 256) < 0 ||
        bof_a2w(cmdline, wcmd, 2048) <= 0) {
        bof_error_text("credentials",
                       "user, password or command line is empty or too long");
        goto done;
    }
    if (domain && domain[0]) {
        if (bof_a2w(domain, wdomain, 256) <= 0) {
            bof_error_text("domain", "domain name is empty or too long");
            goto done;
        }
    } else {
        wdomain[0] = 0;
    }

    bof_memzero(&si, sizeof(si));
    bof_memzero(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.lpDesktop = L"winsta0\\default";

    /* Preferred: the Secondary Logon service starts the process with the
     * user's profile and does not require admin rights.  It refuses to run
     * when the caller is LocalSystem, hence the fallbacks below. */
    if (ADVAPI32$CreateProcessWithLogonW(wuser, wdomain[0] ? wdomain : NULL,
                                         wpass, LOGON_WITH_PROFILE, NULL, wcmd,
                                         CREATE_NEW_CONSOLE, NULL, NULL,
                                         &si, &pi)) {
        if (pid_out) *pid_out = pi.dwProcessId;
        KERNEL32$CloseHandle(pi.hThread);
        KERNEL32$CloseHandle(pi.hProcess);
        rc = 0;
        goto done;
    }
    e1 = KERNEL32$GetLastError();

    if (bof_cred_logon(user, pass, domain, LOGON32_LOGON_INTERACTIVE, &tok) != 0) {
        e2 = KERNEL32$GetLastError();
        bof_error_win32("CreateProcessWithLogonW", e1,
                        "cannot start the process with the supplied credentials");
        bof_error_win32("LogonUser(interactive)", e2,
                        "the credentials were rejected for an interactive logon");
        goto done;
    }

    bof_cred_enable_priv("SeImpersonatePrivilege");
    bof_memzero(&pi, sizeof(pi));
    if (ADVAPI32$CreateProcessWithTokenW(tok, LOGON_WITH_PROFILE, NULL, wcmd,
                                         CREATE_NEW_CONSOLE, NULL, NULL,
                                         &si, &pi)) {
        if (pid_out) *pid_out = pi.dwProcessId;
        KERNEL32$CloseHandle(pi.hThread);
        KERNEL32$CloseHandle(pi.hProcess);
        rc = 0;
        goto done;
    }
    e2 = KERNEL32$GetLastError();

    bof_cred_enable_priv("SeAssignPrimaryTokenPrivilege");
    bof_cred_enable_priv("SeIncreaseQuotaPrivilege");
    if (!ADVAPI32$DuplicateTokenEx(tok, MAXIMUM_ALLOWED, NULL,
                                   SecurityImpersonation, TokenPrimary,
                                   &primary)) {
        e3 = KERNEL32$GetLastError();
    } else {
        STARTUPINFOA siA;
        bof_memzero(&siA, sizeof(siA));
        bof_memzero(&pi, sizeof(pi));
        siA.cb = sizeof(siA);
        siA.lpDesktop = "winsta0\\default";
        if (ADVAPI32$CreateProcessAsUserA(primary, NULL, (LPSTR)cmdline,
                                          NULL, NULL, FALSE,
                                          CREATE_NEW_CONSOLE, NULL, NULL,
                                          &siA, &pi)) {
            if (pid_out) *pid_out = pi.dwProcessId;
            KERNEL32$CloseHandle(pi.hThread);
            KERNEL32$CloseHandle(pi.hProcess);
            rc = 0;
            goto done;
        }
        e3 = KERNEL32$GetLastError();
    }

    bof_error_win32("CreateProcessWithLogonW", e1,
                    "the Secondary Logon path failed");
    bof_error_win32("CreateProcessWithTokenW", e2,
                    "SeImpersonatePrivilege is required for this fallback");
    bof_error_win32("CreateProcessAsUser", e3,
                    "SeAssignPrimaryTokenPrivilege/SeIncreaseQuotaPrivilege are required");

done:
    if (primary) KERNEL32$CloseHandle(primary);
    if (tok) KERNEL32$CloseHandle(tok);
    bof_memzero(wpass, sizeof(wpass));
    return rc;
}

/* Become the supplied user for outbound network authentication only.
 * The caller must call bof_cred_network_end() afterwards. */
static inline int bof_cred_network_begin(const char *user, const char *pass,
                                         const char *domain, HANDLE *tok)
{
    if (bof_cred_logon(user, pass, domain, LOGON32_LOGON_NEW_CREDENTIALS,
                       tok) != 0)
        return -1;
    if (!ADVAPI32$ImpersonateLoggedOnUser(*tok)) {
        KERNEL32$CloseHandle(*tok);
        *tok = NULL;
        return -1;
    }
    return 0;
}

static inline void bof_cred_network_end(HANDLE tok)
{
    ADVAPI32$RevertToSelf();
    if (tok) KERNEL32$CloseHandle(tok);
}

/* Build a COAUTHIDENTITY for COAUTHINFO/CoSetProxyBlanket from an already
 * split account.  The wide buffers must stay alive for the duration of the
 * COM call. */
static inline void bof_cred_auth_identity(COAUTHIDENTITY *id,
                                          const wchar_t *user,
                                          const wchar_t *domain,
                                          const wchar_t *pass)
{
    bof_memzero(id, sizeof(*id));
    id->User = (USHORT *)user;
    id->UserLength = (ULONG)bof_wcslen(user);
    if (domain && domain[0]) {
        id->Domain = (USHORT *)domain;
        id->DomainLength = (ULONG)bof_wcslen(domain);
    }
    id->Password = (USHORT *)pass;
    id->PasswordLength = (ULONG)bof_wcslen(pass);
    id->Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE;
}

#endif /* ADAPTIX_CREDHELPERS_H */
