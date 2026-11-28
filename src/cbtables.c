/*
 * bof-cbtables
 *
 * Windows does not expose the global SetWindowsHookEx chain to user mode, so
 * this BOF maps the observable hook surface instead:
 *   - every top-level/child window's WNDPROC owner module
 *   - WNDPROCs owned by non-system or hook/keylogger-looking DLLs
 *   - AppInit_DLLs in both the 64-bit and WOW64 registry views
 *   - hook-like modules loaded in the current process
 *
 * It deliberately does not perform kernel reads or install a hook.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

typedef struct {
    int budget;
    int shown;
    int suspicious;
} hook_ctx;

static int hook_name(const char *name)
{
    static const char *words[] = {
        "hook", "keylog", "keycap", "intercept", "detour", "easyhook",
        "madcode", "cred", "inject", "spy", "sniff", "capture"
    };
    char low[512];
    int i;
    bof_strncpy(low, name, sizeof(low));
    for (i = 0; low[i]; i++)
        if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    for (i = 0; i < (int)(sizeof(words) / sizeof(words[0])); i++)
        if (bof_strstr(low, words[i])) return 1;
    return 0;
}

static const char *base_name(const char *path)
{
    const char *p = path, *last = path;
    while (p && *p) {
        if (*p == '\\' || *p == '/') last = p + 1;
        p++;
    }
    return last;
}

static void inspect_window(HWND hwnd, const char *kind, hook_ctx *c)
{
    DWORD pid = 0, tid;
    char cls[256] = "", title[256] = "", mod[512] = "";
    LONG_PTR proc;
    HANDLE hp;

    if (c->shown >= c->budget) return;
    tid = USER32$GetWindowThreadProcessId(hwnd, &pid);
    proc = USER32$GetWindowLongPtrA(hwnd, -4 /* GWLP_WNDPROC */);
    if (!proc) return;
    USER32$GetClassNameA(hwnd, cls, sizeof(cls));
    USER32$GetWindowTextA(hwnd, title, sizeof(title));
    if (bof_strlen(title) > 60) title[60] = 0;

    hp = KERNEL32$OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hp) {
        PSAPI$GetMappedFileNameA(hp, (LPVOID)(ULONG_PTR)proc, mod, sizeof(mod));
        KERNEL32$CloseHandle(hp);
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-5s pid=%-6lu tid=%-6lu wndproc=0x%016llx  %s\n",
                 kind, (unsigned long)pid, (unsigned long)tid,
                 (unsigned long long)(ULONG_PTR)proc,
                 mod[0] ? base_name(mod) : "<unknown module>");
    BeaconPrintf(CALLBACK_OUTPUT, "        class=%-32s title=%s\n",
                 cls[0] ? cls : "-", title[0] ? title : "-");
    if (mod[0] && (hook_name(base_name(mod)) ||
                   !(bof_strstr(mod, "\\Windows\\") || bof_strstr(mod, "\\windows\\")))) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "        [!] non-system/hook-like WNDPROC module\n");
        c->suspicious++;
    }
    c->shown++;
}

static BOOL CALLBACK enum_child(HWND hwnd, LPARAM lp)
{
    hook_ctx *c = (hook_ctx *)lp;
    inspect_window(hwnd, "child", c);
    return c->shown < c->budget;
}

static BOOL CALLBACK enum_top(HWND hwnd, LPARAM lp)
{
    hook_ctx *c = (hook_ctx *)lp;
    if (c->shown >= c->budget) return FALSE;
    if (!USER32$IsWindowVisible(hwnd)) return TRUE;
    inspect_window(hwnd, "top", c);
    USER32$EnumChildWindows(hwnd, enum_child, lp);
    return c->shown < c->budget;
}

static void dump_appinit(void)
{
    BeaconPrintf(CALLBACK_OUTPUT, "\n[AppInit_DLLs]\n");
    bof_reg_dump_values(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 32);
    bof_reg_dump_values(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 32);
}

static void dump_current_modules(void)
{
    HANDLE snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,
                                                    KERNEL32$GetCurrentProcessId());
    MODULEENTRY32 me;
    int hits = 0;

    if (snap == INVALID_HANDLE_VALUE) return;
    bof_memzero(&me, sizeof(me));
    me.dwSize = sizeof(me);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[current-process hook-like modules]\n");
    if (KERNEL32$Module32First(snap, &me)) {
        do {
            if (hook_name(me.szModule)) {
                BeaconPrintf(CALLBACK_OUTPUT, "  %-40s 0x%016llx\n",
                             me.szModule, (unsigned long long)(ULONG_PTR)me.modBaseAddr);
                hits++;
            }
            me.dwSize = sizeof(me);
        } while (KERNEL32$Module32Next(snap, &me));
    }
    KERNEL32$CloseHandle(snap);
    if (!hits) BeaconPrintf(CALLBACK_OUTPUT, "  (none)\n");
}

void go(char *args, int alen)
{
    hook_ctx ctx;
    (void)args; (void)alen;

    bof_memzero(&ctx, sizeof(ctx));
    ctx.budget = 200;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ window hook surface ================\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] SetWindowsHookEx chains are kernel/user32 state; this "
                 "maps WNDPROC owners and hook artifacts instead\n");
    BeaconPrintf(CALLBACK_OUTPUT, "  %-5s %-6s %-6s %-18s %s\n",
                 "Kind", "PID", "TID", "WNDPROC", "Module");
    USER32$EnumWindows(enum_top, (LPARAM)&ctx);

    dump_appinit();
    dump_current_modules();

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d window(s) inspected, %d suspicious WNDPROC owner(s)%s\n",
                 ctx.shown, ctx.suspicious,
                 ctx.shown >= ctx.budget ? " (budget reached)" : "");
}
