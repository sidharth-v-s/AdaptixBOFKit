/*
 * wevt-logon-enum [max] - read recent 4624/4625/4672 events from the
 * Security channel through wevtapi and print the useful logon fields.
 *
 * The Security channel normally requires administrative rights.  The BOF
 * reports access denied clearly instead of returning nothing.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define LOGON_XPATH L"*[System[(EventID=4624 or EventID=4625 or EventID=4672)]]"
#define RENDER_CAP  (256 * 1024)

static const wchar_t *w_find(const wchar_t *hay, const wchar_t *needle)
{
    const wchar_t *h, *n;
    if (!hay || !needle || !*needle) return NULL;
    for (h = hay; *h; h++) {
        for (n = needle; *h && *n && *h == *n; h++, n++) { }
        if (!*n) return h - (n - needle);
        if (!*h) break;
    }
    return NULL;
}

/* Extract the text of <tag ...>value</tag>. */
static int xml_tag(const wchar_t *xml, const wchar_t *tag,
                   char *out, int outsz)
{
    wchar_t open[64];
    const wchar_t *p, *q;

    if (!out || outsz <= 0) return -1;
    out[0] = 0;
    bof_wcscpy(open, L"<");
    bof_wcscat(open, tag);
    p = w_find(xml, open);
    if (!p) return -1;
    p = w_find(p, L">");
    if (!p) return -1;
    p++;
    q = w_find(p, L"</");
    if (!q) return -1;

    {
        wchar_t tmp[1024];
        int n = 0;
        while (p < q && *p && n < (int)(sizeof(tmp) / sizeof(tmp[0])) - 1)
            tmp[n++] = *p++;
        tmp[n] = 0;
        bof_w2a(tmp, out, outsz);
    }
    return 0;
}

/* Extract an attribute such as SystemTime="..." from a tag. */
static int xml_attr(const wchar_t *xml, const wchar_t *tag,
                    const wchar_t *attr, char *out, int outsz)
{
    wchar_t open[64], key[64];
    const wchar_t *p, *q;

    if (!out || outsz <= 0) return -1;
    out[0] = 0;
    bof_wcscpy(open, L"<");
    bof_wcscat(open, tag);
    p = w_find(xml, open);
    if (!p) return -1;
    bof_wcscpy(key, attr);
    bof_wcscat(key, L"=\"");
    p = w_find(p, key);
    if (!p) return -1;
    p += bof_wcslen(key);
    q = w_find(p, L"\"");
    if (!q) return -1;

    {
        wchar_t tmp[256];
        int n = 0;
        while (p < q && *p && n < (int)(sizeof(tmp) / sizeof(tmp[0])) - 1)
            tmp[n++] = *p++;
        tmp[n] = 0;
        bof_w2a(tmp, out, outsz);
    }
    return 0;
}

/* Locate the value span for <Data Name="name">...</Data>. */
static int data_span(const wchar_t *xml, const wchar_t *name,
                     const wchar_t **start, const wchar_t **end)
{
    wchar_t needle[128];
    const wchar_t *p, *q;

    bof_wcscpy(needle, L"Name=\"");
    bof_wcscat(needle, name);
    bof_wcscat(needle, L"\"");
    p = w_find(xml, needle);
    if (!p) return -1;
    p = w_find(p, L">");
    if (!p) return -1;
    p++;
    q = w_find(p, L"</Data>");
    if (!q) return -1;
    *start = p;
    *end = q;
    return 0;
}

static int xml_data(const wchar_t *xml, const wchar_t *name,
                    char *out, int outsz)
{
    const wchar_t *p, *q;
    if (!out || outsz <= 0) return -1;
    out[0] = 0;
    if (data_span(xml, name, &p, &q) != 0) return -1;
    {
        wchar_t tmp[1024];
        int n = 0;
        while (p < q && *p && n < (int)(sizeof(tmp) / sizeof(tmp[0])) - 1)
            tmp[n++] = *p++;
        tmp[n] = 0;
        bof_w2a(tmp, out, outsz);
    }
    return 0;
}

static int data_words(const wchar_t *xml, const wchar_t *name)
{
    const wchar_t *p, *q;
    int words = 0, in_word = 0;

    if (data_span(xml, name, &p, &q) != 0) return 0;
    while (p < q) {
        if (*p == L' ' || *p == L'\t' || *p == L'\r' || *p == L'\n') {
            in_word = 0;
        } else if (!in_word) {
            in_word = 1;
            words++;
        }
        p++;
    }
    return words;
}

static void ident(char *out, int outsz, const char *user, const char *domain)
{
    if (!user || !user[0]) {
        bof_strncpy(out, "-", outsz);
    } else if (domain && domain[0]) {
        bof_snprintf(out, outsz, "%s\\%s", domain, user);
    } else {
        bof_strncpy(out, user, outsz);
    }
}

static void print_event(const wchar_t *xml)
{
    char idbuf[16], timebuf[64], computer[128], rec[32];
    int id = 0;

    if (xml_tag(xml, L"EventID", idbuf, sizeof(idbuf)) == 0)
        id = bof_atoi(idbuf);
    if (xml_attr(xml, L"TimeCreated", L"SystemTime",
                 timebuf, sizeof(timebuf)) != 0)
        bof_strncpy(timebuf, "-", sizeof(timebuf));
    if (xml_tag(xml, L"Computer", computer, sizeof(computer)) != 0)
        bof_strncpy(computer, "-", sizeof(computer));
    if (xml_tag(xml, L"EventRecordID", rec, sizeof(rec)) != 0)
        bof_strncpy(rec, "-", sizeof(rec));

    if (id == 4624) {
        char user[128], dom[128], lt[32], ip[64], ws[128], auth[64], who[300];
        xml_data(xml, L"TargetUserName", user, sizeof(user));
        xml_data(xml, L"TargetDomainName", dom, sizeof(dom));
        xml_data(xml, L"LogonType", lt, sizeof(lt));
        xml_data(xml, L"IpAddress", ip, sizeof(ip));
        xml_data(xml, L"WorkstationName", ws, sizeof(ws));
        xml_data(xml, L"AuthenticationPackageName", auth, sizeof(auth));
        ident(who, sizeof(who), user, dom);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[4624] %s host=%s user=%s logon=%s ip=%s ws=%s auth=%s rec=%s\n",
                     timebuf, computer, who,
                     lt[0] ? lt : "-", ip[0] ? ip : "-",
                     ws[0] ? ws : "-", auth[0] ? auth : "-", rec);
    } else if (id == 4625) {
        char user[128], dom[128], lt[32], ip[64], ws[128], st[32], sub[32], who[300];
        xml_data(xml, L"TargetUserName", user, sizeof(user));
        xml_data(xml, L"TargetDomainName", dom, sizeof(dom));
        xml_data(xml, L"LogonType", lt, sizeof(lt));
        xml_data(xml, L"IpAddress", ip, sizeof(ip));
        xml_data(xml, L"WorkstationName", ws, sizeof(ws));
        xml_data(xml, L"Status", st, sizeof(st));
        xml_data(xml, L"SubStatus", sub, sizeof(sub));
        ident(who, sizeof(who), user, dom);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[4625] %s host=%s user=%s logon=%s ip=%s ws=%s status=%s sub=%s rec=%s\n",
                     timebuf, computer, who,
                     lt[0] ? lt : "-", ip[0] ? ip : "-",
                     ws[0] ? ws : "-", st[0] ? st : "-",
                     sub[0] ? sub : "-", rec);
    } else if (id == 4672) {
        char user[128], dom[128], who[300];
        int privs;
        xml_data(xml, L"SubjectUserName", user, sizeof(user));
        xml_data(xml, L"SubjectDomainName", dom, sizeof(dom));
        privs = data_words(xml, L"PrivilegeList");
        ident(who, sizeof(who), user, dom);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[4672] %s host=%s user=%s privileges=%d rec=%s\n",
                     timebuf, computer, who, privs, rec);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[%d] %s host=%s rec=%s\n",
                     id, timebuf, computer, rec);
    }
}

void go(char *args, int alen)
{
    datap parser;
    char *maxarg = NULL;
    int mlen = 0, maxev = 25, shown = 0;
    EVT_HANDLE query;
    EVT_HANDLE events[8];
    DWORD err;

    BeaconDataParse(&parser, args, alen);
    maxarg = BeaconDataExtract(&parser, &mlen);
    if (maxarg && maxarg[0]) maxev = bof_atoi(maxarg);
    if (maxev <= 0) maxev = 25;
    if (maxev > 200) maxev = 200;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Recent Security logon events (4624/4625/4672), newest first\n");

    query = WEVTAPI$EvtQuery(NULL, L"Security", LOGON_XPATH,
                             EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!query) {
        err = KERNEL32$GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            BeaconPrintf(CALLBACK_ERROR,
                         "[!] Access denied reading the Security channel. "
                         "Run the agent as an administrator or with "
                         "SeSecurityPrivilege.\n");
        } else if (err == ERROR_EVT_CHANNEL_NOT_FOUND) {
            BeaconPrintf(CALLBACK_ERROR,
                         "[!] Security event channel was not found.\n");
        } else {
            BeaconPrintf(CALLBACK_ERROR,
                         "[!] EvtQuery(Security) failed: %lu\n",
                         (unsigned long)err);
        }
        return;
    }

    while (shown < maxev) {
        DWORD got = 0, i;
        err = ERROR_SUCCESS;

        if (!WEVTAPI$EvtNext(query, 8, events, 1000, 0, &got)) {
            err = KERNEL32$GetLastError();
            if (err == ERROR_NO_MORE_ITEMS) break;
            if (err == ERROR_TIMEOUT) continue;
            BeaconPrintf(CALLBACK_ERROR,
                         "[!] EvtNext failed: %lu\n", (unsigned long)err);
            break;
        }
        if (got == 0) break;

        for (i = 0; i < got && shown < maxev; i++) {
            DWORD used = 0, props = 0;
            PVOID xml = NULL;

            if (!WEVTAPI$EvtRender(NULL, events[i], EvtRenderEventXml, 0,
                                   NULL, &used, &props)) {
                DWORD rerr = KERNEL32$GetLastError();
                if (rerr != ERROR_INSUFFICIENT_BUFFER || used == 0 ||
                    used > RENDER_CAP) {
                    BeaconPrintf(CALLBACK_ERROR,
                                 "[!] EvtRender size query failed: %lu\n",
                                 (unsigned long)rerr);
                    WEVTAPI$EvtClose(events[i]);
                    continue;
                }
            }

            xml = KERNEL32$VirtualAlloc(NULL, used, MEM_COMMIT | MEM_RESERVE,
                                        PAGE_READWRITE);
            if (!xml) {
                BeaconPrintf(CALLBACK_ERROR,
                             "[!] unable to allocate %lu bytes for event XML\n",
                             (unsigned long)used);
                WEVTAPI$EvtClose(events[i]);
                continue;
            }

            if (WEVTAPI$EvtRender(NULL, events[i], EvtRenderEventXml, used,
                                  xml, &used, &props)) {
                print_event((const wchar_t *)xml);
                shown++;
            } else {
                BeaconPrintf(CALLBACK_ERROR,
                             "[!] EvtRender failed: %lu\n",
                             (unsigned long)KERNEL32$GetLastError());
            }
            KERNEL32$VirtualFree(xml, 0, MEM_RELEASE);
            WEVTAPI$EvtClose(events[i]);
        }

        for (; i < got; i++) WEVTAPI$EvtClose(events[i]);

        if (err == ERROR_NO_MORE_ITEMS) break;
    }

    WEVTAPI$EvtClose(query);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] Events displayed: %d\n", shown);
    if (!shown)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] No matching events were returned (empty log or "
                     "retention/policy filtering).\n");
}
