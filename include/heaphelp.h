/*
 * AdaptixBOFKit - live heap enumeration and string scanning.
 *
 * Heap32ListFirst/Heap32First walk another process's heaps through the
 * toolhelp snapshot.  Each committed block is then read with
 * ReadProcessMemory and scanned for printable ASCII/UTF-16 strings.
 */
#ifndef ADAPTIX_HEAPHELP_H
#define ADAPTIX_HEAPHELP_H

#include <windows.h>
#include "bofdefs.h"
#include "helpers.h"
#include "prochunt.h"

typedef int (*bof_block_cb)(ULONG_PTR addr, SIZE_T size, DWORD flags, void *ctx);
typedef int (*bof_hit_cb)(ULONG_PTR addr, const char *text, void *ctx);

static inline int bof_heap_blocks(DWORD pid, bof_block_cb cb, void *ctx)
{
    HANDLE snap;
    HEAPLIST32 hl;
    int heaps = 0;

    snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        bof_error_win32("CreateToolhelp32Snapshot(heap)",
                        KERNEL32$GetLastError(),
                        "the target may be protected or the PID invalid");
        bof_error_num("pid", (unsigned long long)pid);
        return -1;
    }
    bof_memzero(&hl, sizeof(hl));
    hl.dwSize = sizeof(hl);
    if (!KERNEL32$Heap32ListFirst(snap, &hl)) {
        DWORD e = KERNEL32$GetLastError();
        if (e) bof_error_win32("Heap32ListFirst", e,
                              "heap list is unavailable for this process");
        KERNEL32$CloseHandle(snap);
        return 0;
    }
    do {
        HEAPENTRY32 he;
        bof_memzero(&he, sizeof(he));
        he.dwSize = sizeof(he);
        if (!KERNEL32$Heap32First(&he, pid, hl.th32HeapID))
            continue;
        heaps++;
        do {
            if (cb && cb((ULONG_PTR)he.dwAddress, (SIZE_T)he.dwBlockSize,
                         he.dwFlags, ctx) != 0) {
                KERNEL32$CloseHandle(snap);
                return heaps;
            }
            he.dwSize = sizeof(he);
        } while (KERNEL32$Heap32Next(&he));
        hl.dwSize = sizeof(hl);
    } while (KERNEL32$Heap32ListNext(snap, &hl));
    KERNEL32$CloseHandle(snap);
    return heaps;
}

static inline int bof_ascii(int c)
{
    return c >= 0x20 && c < 0x7f;
}

/* Scan a block for printable ASCII strings. */
static inline int bof_scan_ascii(const unsigned char *buf, int len,
                                 ULONG_PTR base, int minlen,
                                 bof_hit_cb cb, void *ctx)
{
    int i = 0, hits = 0;
    while (i < len) {
        int start;
        while (i < len && !bof_ascii(buf[i])) i++;
        start = i;
        while (i < len && bof_ascii(buf[i])) i++;
        if (i - start >= minlen) {
            char tmp[2048];
            int n = i - start;
            if (n > (int)sizeof(tmp) - 1) n = sizeof(tmp) - 1;
            bof_memcpy(tmp, buf + start, n);
            tmp[n] = 0;
            if (cb) hits += cb(base + start, tmp, ctx);
        }
    }
    return hits;
}

/* Scan a block for UTF-16LE ASCII strings. */
static inline int bof_scan_utf16(const unsigned char *buf, int len,
                                 ULONG_PTR base, int minlen,
                                 bof_hit_cb cb, void *ctx)
{
    int i = 0, hits = 0;
    while (i + 1 < len) {
        int start;
        while (i + 1 < len && !(bof_ascii(buf[i]) && buf[i + 1] == 0)) i += 2;
        start = i;
        while (i + 1 < len && bof_ascii(buf[i]) && buf[i + 1] == 0) i += 2;
        if ((i - start) / 2 >= minlen) {
            char tmp[2048];
            int j, n = (i - start) / 2;
            if (n > (int)sizeof(tmp) - 1) n = sizeof(tmp) - 1;
            for (j = 0; j < n; j++) tmp[j] = (char)buf[start + j * 2];
            tmp[n] = 0;
            if (cb) hits += cb(base + start, tmp, ctx);
        }
    }
    return hits;
}

static inline char bof_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
}

/* Glob-ish matcher: '*' = any run, '?' or '.' = one char.  Anchors ^/$ work. */
static inline int bof_glob_match(const char *text, const char *pat)
{
    const char *t = text, *p = pat;
    const char *star = NULL, *mark = NULL;
    int anchor_start = 0, anchor_end = 0;

    if (!text || !pat) return 0;
    if (*p == '^') { anchor_start = 1; p++; }
    {
        int n = bof_strlen(p);
        if (n > 0 && p[n - 1] == '$') { anchor_end = 1; }
    }
    if (anchor_start) {
        /* Match only from the start. */
        while (*p && *t) {
            if (*p == '*') { p++; continue; }
            if (*p == '?' || *p == '.') { p++; t++; continue; }
            if (bof_lower((unsigned char)*p) != bof_lower((unsigned char)*t))
                return 0;
            p++; t++;
        }
        while (*p == '*') p++;
        if (*p == '$' && !*(p + 1)) return *t == 0;
        return *p == 0;
    }

    while (*t) {
        if (*p == '*') {
            star = p++;
            mark = t;
        } else if (*p == '?' || *p == '.') {
            p++; t++;
        } else if (*p && bof_lower((unsigned char)*p) ==
                           bof_lower((unsigned char)*t)) {
            p++; t++;
        } else if (star) {
            p = star + 1;
            t = ++mark;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    if (anchor_end) {
        if (*p == '$' && !*(p + 1)) return 1;
        return 0;
    }
    return *p == 0;
}

/* Match against a comma/semicolon/pipe separated pattern list. */
static inline int bof_patterns_match(const char *text, const char *patterns)
{
    char list[1024];
    char *p;
    bof_strncpy(list, patterns ? patterns : "", sizeof(list));
    p = list;
    while (p && *p) {
        char *sep = p;
        char pat[256];
        int n;
        while (*sep && *sep != ',' && *sep != ';' && *sep != '|') sep++;
        n = (int)(sep - p);
        if (n > (int)sizeof(pat) - 1) n = sizeof(pat) - 1;
        bof_memcpy(pat, p, n);
        pat[n] = 0;
        {
            char *q = pat;
            while (*q == ' ' || *q == '\t') q++;
            if (*q && bof_glob_match(text, q)) return 1;
        }
        if (*sep) sep++;
        p = sep;
    }
    return 0;
}

#endif /* ADAPTIX_HEAPHELP_H */
