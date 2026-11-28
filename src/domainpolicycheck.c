/*
 * bof-domainpolicycheck
 *
 * Read the Default Domain Policy and Default Domain Controllers Policy
 * directly from SYSVOL and parse GptTmpl.inf.  That file is the authoritative
 * source for:
 *
 *   [Privilege Rights]  SeDebugPrivilege, SeTcbPrivilege, backup/restore,
 *                       take-ownership, impersonate, load-driver, ...
 *   [Event Audit]       audit policy baked into the domain
 *   [Group Membership]  restricted groups (who is force-added to what)
 *   [System Access]     password/lockout policy
 *   [Registry Values]   security options pushed by policy
 *
 * Every SID in a value is resolved to DOMAIN\name.  Broad groups granted
 * SeDebugPrivilege or SeTcbPrivilege are flagged.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define DDP_GUID "{31B2F340-016D-11D2-945F-00C04FB984F9}"
#define DDCP_GUID "{6AC1786C-016F-11D2-945F-00C04FB984F9}"
#define MAX_LINES 600

static int is_broad_sid(const char *sid)
{
    if (bof_strcmp(sid, "S-1-1-0") == 0) return 1;      /* Everyone */
    if (bof_strcmp(sid, "S-1-5-11") == 0) return 1;     /* Authenticated Users */
    if (bof_strcmp(sid, "S-1-5-32-545") == 0) return 1; /* BUILTIN\Users */
    if (bof_strcmp(sid, "S-1-5-7") == 0) return 1;      /* Anonymous */
    return 0;
}

static void resolve_line(const char *line)
{
    const char *p = line;
    int shown = 0;

    while (p && (p = bof_strstr(p, "*S-1-")) != NULL && shown < 32) {
        char tok[256];
        int n = 0;
        const char *q = p + 1; /* skip '*' */
        while (*q && *q != ',' && *q != ' ' && *q != '\t' &&
               *q != '_' && n < (int)sizeof(tok) - 1) {
            tok[n++] = *q++;
        }
        tok[n] = 0;
        if (n > 2) {
            PSID sid = NULL;
            if (ADVAPI32$ConvertStringSidToSidA(tok, &sid) && sid) {
                char name[256], domain[256];
                DWORD nlen = sizeof(name), dlen = sizeof(domain);
                SID_NAME_USE use;
                if (ADVAPI32$LookupAccountSidA(NULL, sid, name, &nlen,
                                               domain, &dlen, &use) && name[0]) {
                    BeaconPrintf(CALLBACK_OUTPUT, "        %s -> %s%s%s%s\n",
                                 tok,
                                 domain[0] ? domain : "", domain[0] ? "\\" : "",
                                 name,
                                 is_broad_sid(tok) ? "  [!] broad group" : "");
                } else {
                    BeaconPrintf(CALLBACK_OUTPUT, "        %s -> (unresolved)\n",
                                 tok);
                }
                KERNEL32$LocalFree(sid);
            }
        }
        p = q;
        shown++;
    }
}

static int interesting_privilege(const char *key)
{
    static const char *names[] = {
        "SeDebugPrivilege", "SeTcbPrivilege", "SeBackupPrivilege",
        "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
        "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege",
        "SeLoadDriverPrivilege", "SeCreateTokenPrivilege",
        "SeEnableDelegationPrivilege", "SeRemoteShutdownPrivilege",
        "SeSecurityPrivilege", "SeRelabelPrivilege",
        "SeTrustedCredManAccessPrivilege", "SeMachineAccountPrivilege",
        NULL
    };
    int i;
    for (i = 0; names[i]; i++)
        if (bof_stricmp(key, names[i]) == 0) return 1;
    return 0;
}

static void parse_inf(const char *text, int len, const char *label)
{
    int pos = 0, emitted = 0;
    char section[128] = "";
    int dangerous = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s]\n", label);

    while (pos < len && emitted < MAX_LINES) {
        int start = pos;
        char line[2048];
        int n = 0;
        char *eq;

        while (pos < len && text[pos] != '\n' && text[pos] != '\r') pos++;
        n = pos - start;
        if (n > (int)sizeof(line) - 1) n = sizeof(line) - 1;
        bof_memcpy(line, text + start, n);
        line[n] = 0;
        while (pos < len && (text[pos] == '\r' || text[pos] == '\n')) pos++;

        bof_trim(line);
        if (!line[0] || line[0] == ';' || line[0] == '#') continue;

        if (line[0] == '[') {
            char *close = bof_strchr(line, ']');
            if (close) *close = 0;
            bof_strncpy(section, line + 1, sizeof(section));

            /* Only print the sections the operator cares about. */
            if (bof_stricmp(section, "Privilege Rights") == 0 ||
                bof_stricmp(section, "Event Audit") == 0 ||
                bof_stricmp(section, "Group Membership") == 0 ||
                bof_stricmp(section, "System Access") == 0 ||
                bof_stricmp(section, "Registry Values") == 0 ||
                bof_stricmp(section, "Version") == 0) {
                BeaconPrintf(CALLBACK_OUTPUT, "\n  [%s]\n", section);
                emitted++;
            }
            continue;
        }

        if (bof_stricmp(section, "Privilege Rights") == 0) {
            eq = bof_strchr(line, '=');
            if (eq) {
                char key[128];
                int klen = (int)(eq - line);
                if (klen > (int)sizeof(key) - 1) klen = sizeof(key) - 1;
                bof_memcpy(key, line, klen);
                key[klen] = 0;
                bof_trim(key);
                BeaconPrintf(CALLBACK_OUTPUT, "    %-34s =%s\n",
                             key, eq + 1);
                emitted++;
                resolve_line(eq + 1);
                if (interesting_privilege(key)) {
                    /* Broad groups on these privileges are a finding. */
                    const char *v = eq + 1;
                    if (bof_strstr(v, "*S-1-1-0") ||
                        bof_strstr(v, "*S-1-5-11") ||
                        bof_strstr(v, "*S-1-5-32-545"))
                        dangerous++;
                }
            }
        } else if (bof_stricmp(section, "Event Audit") == 0 ||
                   bof_stricmp(section, "System Access") == 0 ||
                   bof_stricmp(section, "Group Membership") == 0 ||
                   bof_stricmp(section, "Registry Values") == 0 ||
                   bof_stricmp(section, "Version") == 0) {
            BeaconPrintf(CALLBACK_OUTPUT, "    %s\n", line);
            emitted++;
            if (bof_stricmp(section, "Group Membership") == 0)
                resolve_line(line);
        }
    }

    if (emitted >= MAX_LINES)
        BeaconPrintf(CALLBACK_OUTPUT, "  ... output truncated\n");
    if (dangerous)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [!] %d privileged right(s) granted to a broad group\n",
                     dangerous);
}

static void check_policy(const char *domain, const char *guid, const char *label)
{
    char path[1024];
    unsigned char *raw = NULL;
    unsigned int rawsz = 0;
    char *text = NULL;
    int textlen = 0;

    bof_snprintf(path, sizeof(path),
                 "\\\\%s\\SYSVOL\\%s\\Policies\\%s\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf",
                 domain, domain, guid);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[path] %s\n", path);

    if (bof_read_file(path, &raw, &rawsz) != 0 || !raw) {
        bof_error_win32("CreateFileA(GptTmpl.inf)", KERNEL32$GetLastError(),
                        "SYSVOL may be unreachable or the file is missing");
        bof_error_context("path", path);
        return;
    }

    if (rawsz >= 2 && raw[0] == 0xff && raw[1] == 0xfe) {
        /* UTF-16LE */
        unsigned int i;
        textlen = (int)((rawsz - 2) / 2);
        text = (char *)KERNEL32$VirtualAlloc(NULL, (SIZE_T)textlen + 1,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (text) {
            for (i = 0; i < (unsigned int)textlen; i++)
                text[i] = (char)((wchar_t *)&raw[2])[i];
            text[textlen] = 0;
        }
    } else {
        textlen = (int)rawsz;
        text = (char *)KERNEL32$VirtualAlloc(NULL, (SIZE_T)textlen + 1,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (text) {
            bof_memcpy(text, raw, rawsz);
            text[textlen] = 0;
        }
    }
    KERNEL32$VirtualFree(raw, 0, MEM_RELEASE);

    if (text) {
        parse_inf(text, textlen, label);
        KERNEL32$VirtualFree(text, 0, MEM_RELEASE);
    } else {
        bof_error_text("GptTmpl.inf", "out of memory while decoding the file");
    }
}

void go(char *args, int alen)
{
    char domain[256] = "";
    DWORD dlen = sizeof(domain);
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ domain policy check ================\n");

    if (!KERNEL32$GetComputerNameExA(ComputerNameDnsDomain, domain, &dlen) ||
        !domain[0]) {
        bof_error_win32("GetComputerNameEx(DnsDomain)", KERNEL32$GetLastError(),
                        "the host is not joined to an AD domain");
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] domain: %s\n", domain);

    check_policy(domain, DDP_GUID, "Default Domain Policy");
    check_policy(domain, DDCP_GUID, "Default Domain Controllers Policy");

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] GptTmpl.inf is only the security half of policy; "
                 "registry/preferences XML is covered by bof-gpocheck\n");
}
