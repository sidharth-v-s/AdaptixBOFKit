/*
 * bof-findobjects <mutant|event|semaphore|module> <name> [max]
 *
 * Hunt for kernel objects (mutants, events, semaphores) by name across all
 * processes, or for a loaded module by name.  Modules come from the PEB
 * loader list; handles come from SystemExtendedHandleInformation and are
 * duplicated into this process for NtQueryObject.
 *
 * Requires PROCESS_DUP_HANDLE on the owning processes for handle searches.
 * Names are matched case-insensitively as substrings; an empty name lists
 * every object of the requested type.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "prochunt.h"
#include "syshelp.h"

typedef struct {
    USHORT len;
    USHORT max;
    PWSTR  buf;
} BOF_USTR;

typedef struct {
    BOF_USTR type;
    ULONG total_objects;
} BOF_OBJ_TYPE;

typedef struct {
    BOF_USTR name;
} BOF_OBJ_NAME;

typedef struct {
    DWORD pid;
    HANDLE hp;
} BOF_PROC_CACHE;

static int ci_contains(const char *hay, const char *needle)
{
    int n, i, j;
    if (!needle || !needle[0]) return 1;
    if (!hay) return 0;
    n = bof_strlen(needle);
    for (i = 0; hay[i]; i++) {
        for (j = 0; j < n; j++) {
            char a = hay[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (!a || a != b) break;
        }
        if (j == n) return 1;
    }
    return 0;
}

static HANDLE cached_open(BOF_PROC_CACHE *cache, int *n, DWORD pid)
{
    int i;
    HANDLE hp;

    for (i = 0; i < *n; i++)
        if (cache[i].pid == pid) return cache[i].hp;
    if (*n >= 128) return NULL;
    hp = KERNEL32$OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
    if (!hp) return NULL;
    cache[*n].pid = pid;
    cache[*n].hp = hp;
    (*n)++;
    return hp;
}

static void close_cache(BOF_PROC_CACHE *cache, int n)
{
    int i;
    for (i = 0; i < n; i++)
        if (cache[i].hp) KERNEL32$CloseHandle(cache[i].hp);
}

static int query_type(HANDLE h, char *out, int outsz)
{
    BYTE buf[2048];
    ULONG got = 0;
    NTSTATUS st;
    BOF_OBJ_TYPE *ti;
    int chars, i;

    out[0] = 0;
    st = NTDLL$NtQueryObject(h, 2 /* ObjectTypeInformation */, buf, sizeof(buf), &got);
    if (st < 0) return -1;
    ti = (BOF_OBJ_TYPE *)buf;
    if (!ti->type.buf || !ti->type.len) return -1;
    chars = ti->type.len / 2;
    if (chars > outsz - 1) chars = outsz - 1;
    for (i = 0; i < chars; i++) {
        wchar_t c = ti->type.buf[i];
        out[i] = (c && c < 128) ? (char)c : '?';
    }
    out[chars] = 0;
    return 0;
}

static int query_name(HANDLE h, char *out, int outsz)
{
    BYTE buf[4096];
    ULONG got = 0;
    NTSTATUS st;
    BOF_OBJ_NAME *ni;
    int chars, i;

    out[0] = 0;
    st = NTDLL$NtQueryObject(h, 1 /* ObjectNameInformation */, buf, sizeof(buf), &got);
    if (st < 0) return -1;
    ni = (BOF_OBJ_NAME *)buf;
    if (!ni->name.buf || !ni->name.len) return -1;
    chars = ni->name.len / 2;
    if (chars > outsz - 1) chars = outsz - 1;
    for (i = 0; i < chars; i++) {
        wchar_t c = ni->name.buf[i];
        out[i] = (c && c < 128) ? (char)c : '?';
    }
    out[chars] = 0;
    return 0;
}

typedef struct {
    const char *needle;
    int max;
    int hits;
} MOD_CTX;

static int mod_cb(const bof_proc_entry *pe, void *vctx)
{
    MOD_CTX *ctx = (MOD_CTX *)vctx;
    HANDLE hp;
    unsigned long long peb = 0;

    if (ctx->hits >= ctx->max) return 1;
    if (pe->pid == 0) return 0;

    hp = KERNEL32$OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                              FALSE, pe->pid);
    if (!hp) return 0;
    if (bof_proc_peb(hp, &peb, NULL) == 0) {
        unsigned long long ldr = 0, head = 0, cur = 0;
        int guard;
        if (bof_read_proc(hp, peb + 0x18, &ldr, sizeof(ldr)) == (int)sizeof(ldr) &&
            ldr) {
            head = ldr + 0x10;
            if (bof_read_proc(hp, head, &cur, sizeof(cur)) == (int)sizeof(cur)) {
                for (guard = 0; guard < 1024 && cur && cur != head; guard++) {
                    unsigned long long entry = cur - 0x10;
                    unsigned long long base = 0;
                    unsigned int size = 0;
                    char name[512];
                    char link[16];

                    bof_read_proc(hp, entry + 0x30, &base, sizeof(base));
                    bof_read_proc(hp, entry + 0x40, &size, sizeof(size));
                    name[0] = 0;
                    bof_proc_ustring(hp, entry, 0x48, name, sizeof(name));
                    if (ci_contains(name, ctx->needle)) {
                        BeaconPrintf(CALLBACK_OUTPUT,
                                     "  PID %-6lu %-28s %-32s 0x%llx (%u bytes)\n",
                                     (unsigned long)pe->pid, pe->image, name,
                                     base, size);
                        if (++ctx->hits >= ctx->max) break;
                    }
                    if (bof_read_proc(hp, cur, link, sizeof(link)) != (int)sizeof(link))
                        break;
                    bof_memcpy(&cur, link, sizeof(cur));
                }
            }
        }
    }
    KERNEL32$CloseHandle(hp);
    return (ctx->hits >= ctx->max) ? 1 : 0;
}

void go(char *args, int alen)
{
    datap parser;
    char *kind = "", *needle = "", *pp = "";
    int klen = 0, nlen = 0, plen = 0;
    int max = 200;
    int is_module = 0;

    BeaconDataParse(&parser, args, alen);
    kind = BeaconDataExtract(&parser, &klen);
    needle = BeaconDataExtract(&parser, &nlen);
    pp = BeaconDataExtract(&parser, &plen);
    if (pp && pp[0]) max = bof_atoi(pp);
    if (max <= 0 || max > 2000) max = 200;
    if (!kind || !kind[0]) kind = "mutant";
    if (!needle) needle = "";

    is_module = (bof_stricmp(kind, "module") == 0 ||
                 bof_stricmp(kind, "dll") == 0);

    if (is_module) {
        MOD_CTX ctx;
        ctx.needle = needle;
        ctx.max = max;
        ctx.hits = 0;
        BeaconPrintf(CALLBACK_OUTPUT,
                     "================ modules matching \"%s\" ================\n",
                     needle);
        bof_enum_processes(mod_cb, &ctx);
        BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d process/module hit(s)\n", ctx.hits);
        return;
    }

    {
        const char *want = kind;
        void *buf = NULL;
        ULONG len = 0;
        NTSTATUS st;
        SYSTEM_HANDLE_INFORMATION_EX *info;
        BOF_PROC_CACHE cache[128];
        int cache_n = 0;
        ULONG_PTR i;
        int hits = 0, queried = 0;

        if (bof_stricmp(kind, "mutant") == 0) want = "Mutant";
        else if (bof_stricmp(kind, "event") == 0) want = "Event";
        else if (bof_stricmp(kind, "semaphore") == 0) want = "Semaphore";
        else {
            BeaconPrintf(CALLBACK_ERROR,
                         "usage: findobjects <mutant|event|semaphore|module> <name> [max]\n");
            return;
        }

        st = bof_nt_si(SystemExtendedHandleInformation, &buf, &len);
        if (st < 0 || !buf) {
            bof_error_ntstatus("NtQuerySystemInformation(handles)", st,
                               "cannot enumerate the system handle table");
            return;
        }
        info = (SYSTEM_HANDLE_INFORMATION_EX *)buf;

        BeaconPrintf(CALLBACK_OUTPUT,
                     "================ %s handles matching \"%s\" ================\n",
                     want, needle);

        for (i = 0; i < info->NumberOfHandles && hits < max; i++) {
            SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX *e = &info->Handles[i];
            DWORD pid = (DWORD)e->UniqueProcessId;
            HANDLE src, dup = NULL, use;
            char type[64], name[512], image[260];
            int same;

            if (!pid) continue;
            use = (HANDLE)e->HandleValue;
            if (pid != KERNEL32$GetCurrentProcessId()) {
                HANDLE hp = cached_open(cache, &cache_n, pid);
                if (!hp) continue;
                if (!KERNEL32$DuplicateHandle(hp, use, KERNEL32$GetCurrentProcess(),
                                              &dup, 0, FALSE, DUPLICATE_SAME_ACCESS))
                    continue;
                src = dup;
            } else {
                src = use;
            }

            if (query_type(src, type, sizeof(type)) != 0) {
                if (dup) KERNEL32$CloseHandle(dup);
                continue;
            }
            queried++;
            same = (bof_stricmp(type, want) == 0);
            if (!same) {
                if (dup) KERNEL32$CloseHandle(dup);
                continue;
            }
            if (query_name(src, name, sizeof(name)) != 0)
                name[0] = 0;
            if (ci_contains(name, needle)) {
                image[0] = 0;
                if (bof_pid_to_name(pid, image, sizeof(image)) != 0)
                    bof_strcpy(image, "?");
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  PID %-6lu %-28s %-9s %s\n",
                             (unsigned long)pid, image, type,
                             name[0] ? name : "(unnamed)");
                hits++;
            }
            if (dup) KERNEL32$CloseHandle(dup);
        }

        close_cache(cache, cache_n);
        KERNEL32$VirtualFree(buf, 0, MEM_RELEASE);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "\n[*] %d hit(s); %d handle(s) type-queried\n", hits, queried);
    }
}
