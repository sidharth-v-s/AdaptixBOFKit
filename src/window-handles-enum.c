/*
 * window-handles-enum [pid] - enumerate top-level and child window handles
 * across processes, with the owning PID/thread/process and window class.
 *
 * The clipboard owner (the window that currently holds the clipboard) is
 * reported separately.  This is the handle an operator can use to inspect
 * clipboard contents through normal USER32 APIs.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define MAX_PROC_CACHE 256
#define MAX_WINDOWS    2000

typedef struct {
    DWORD pid;
    char name[96];
} proc_entry;

typedef struct {
    DWORD filter_pid;
    DWORD max;
    DWORD shown;
    int cache_count;
    proc_entry cache[MAX_PROC_CACHE];
} enum_state;

static const char *proc_name(enum_state *st, DWORD pid)
{
    int i, ok;

    for (i = 0; i < st->cache_count; i++) {
        if (st->cache[i].pid == pid) return st->cache[i].name;
    }
    if (st->cache_count >= MAX_PROC_CACHE) return "?";

    st->cache[st->cache_count].pid = pid;
    st->cache[st->cache_count].name[0] = 0;
    ok = bof_pid_to_name(pid, st->cache[st->cache_count].name,
                         sizeof(st->cache[st->cache_count].name));
    if (ok != 0) bof_strncpy(st->cache[st->cache_count].name, "?", 2);
    return st->cache[st->cache_count++].name;
}

static void window_fields(HWND hwnd, DWORD *pid, DWORD *tid,
                          char *cls, int clssz, char *title, int titlesz,
                          HWND *owner, int *visible)
{
    *pid = 0; *tid = 0;
    *tid = USER32$GetWindowThreadProcessId(hwnd, pid);
    cls[0] = 0;
    USER32$GetClassNameA(hwnd, cls, clssz);
    title[0] = 0;
    if (USER32$GetWindowTextLengthA(hwnd) > 0)
        USER32$GetWindowTextA(hwnd, title, titlesz);
    *owner = USER32$GetWindow(hwnd, 4 /* GW_OWNER */);
    *visible = USER32$IsWindowVisible(hwnd) ? 1 : 0;
}

static BOOL CALLBACK enum_child(HWND hwnd, LPARAM lparam)
{
    enum_state *st = (enum_state *)lparam;
    DWORD pid = 0, tid = 0;
    HWND owner = NULL;
    char cls[128], title[160];
    int visible = 0;

    if (st->shown >= st->max) return FALSE;

    window_fields(hwnd, &pid, &tid, cls, sizeof(cls),
                  title, sizeof(title), &owner, &visible);
    if (st->filter_pid && pid != st->filter_pid) return TRUE;

    if (!cls[0] && !title[0]) return TRUE;
    BeaconPrintf(CALLBACK_OUTPUT,
                 "    child 0x%llx  pid=%lu tid=%lu vis=%s class=%s title=%s\n",
                 (unsigned long long)(ULONG_PTR)hwnd,
                 (unsigned long)pid, (unsigned long)tid,
                 visible ? "Y" : "N", cls[0] ? cls : "-",
                 title[0] ? title : "-");
    st->shown++;
    return TRUE;
}

static BOOL CALLBACK enum_top(HWND hwnd, LPARAM lparam)
{
    enum_state *st = (enum_state *)lparam;
    DWORD pid = 0, tid = 0;
    HWND owner = NULL;
    char cls[128], title[160];
    int visible = 0;

    if (st->shown >= st->max) return FALSE;

    window_fields(hwnd, &pid, &tid, cls, sizeof(cls),
                  title, sizeof(title), &owner, &visible);
    if (st->filter_pid && pid != st->filter_pid) return TRUE;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "0x%llx  pid=%-6lu tid=%-6lu vis=%s owner=0x%llx  %-24s %-14s %s\n",
                 (unsigned long long)(ULONG_PTR)hwnd,
                 (unsigned long)pid, (unsigned long)tid,
                 visible ? "Y" : "N",
                 (unsigned long long)(ULONG_PTR)owner,
                 cls[0] ? cls : "-", proc_name(st, pid),
                 title[0] ? title : "-");
    st->shown++;

    if (st->shown < st->max)
        USER32$EnumChildWindows(hwnd, enum_child, (LPARAM)st);
    return TRUE;
}

static void describe_window(const char *label, HWND hwnd)
{
    enum_state st;
    DWORD pid = 0, tid = 0;
    HWND owner = NULL;
    char cls[128], title[160];
    int visible = 0;

    bof_memzero(&st, sizeof(st));
    st.max = 1;
    if (!hwnd) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-18s <none>\n", label);
        return;
    }
    window_fields(hwnd, &pid, &tid, cls, sizeof(cls),
                  title, sizeof(title), &owner, &visible);
    BeaconPrintf(CALLBACK_OUTPUT, "  %-18s 0x%llx pid=%lu %s class=%s title=%s\n",
                 label, (unsigned long long)(ULONG_PTR)hwnd,
                 (unsigned long)pid, proc_name(&st, pid),
                 cls[0] ? cls : "-", title[0] ? title : "-");
}

void go(char *args, int alen)
{
    datap parser;
    char *pidarg = NULL;
    int plen = 0;
    enum_state st;
    ULONGLONG start;

    bof_memzero(&st, sizeof(st));
    st.max = MAX_WINDOWS;

    BeaconDataParse(&parser, args, alen);
    pidarg = BeaconDataExtract(&parser, &plen);
    if (pidarg && pidarg[0] && bof_stricmp(pidarg, "all") != 0)
        st.filter_pid = (DWORD)bof_atoi(pidarg);

    start = KERNEL32$GetTickCount64();
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Window handles%s\n",
                 st.filter_pid ? " (filtered by PID)" : " across all processes");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "HWND                PID     TID     VIS OWNER               CLASS                    PROCESS        TITLE\n");

    USER32$EnumWindows(enum_top, (LPARAM)&st);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] Windows shown: %lu (limit %lu)\n",
                 (unsigned long)st.shown, (unsigned long)st.max);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Unique processes seen: %d\n", st.cache_count);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Enumeration time: %lu ms\n",
                 (unsigned long)(KERNEL32$GetTickCount64() - start));

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] Clipboard / foreground handles\n");
    describe_window("Clipboard owner", USER32$GetClipboardOwner());
    describe_window("Open clipboard", USER32$GetOpenClipboardWindow());
    describe_window("Foreground window", USER32$GetForegroundWindow());
    describe_window("Shell window", USER32$GetShellWindow());
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-18s %lu\n", "Clipboard sequence",
                 (unsigned long)USER32$GetClipboardSequenceNumber());
    if (!USER32$GetClipboardOwner()) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] Clipboard currently has no owner (open/free).\n");
    }
}
