/*
 * AdaptixBOFKit - offline registry hive helpers.
 *
 * RegLoadAppKeyA loads a hive without mounting it in the registry and without
 * requiring administrator rights, as long as the file is readable.  Some
 * hives (or some ACLs) refuse that path, so a copy in %TEMP% plus the classic
 * RegLoadKeyA with SeRestore/SeBackup privilege is used as a fallback.
 */
#ifndef ADAPTIX_HIVEHELP_H
#define ADAPTIX_HIVEHELP_H

#include <windows.h>
#include "bofdefs.h"
#include "helpers.h"

#ifndef REG_PROCESS_APPKEY
#define REG_PROCESS_APPKEY 0x00000001
#endif

typedef struct {
    HKEY key;
    int  appkey;            /* 1 = RegLoadAppKey, 0 = RegLoadKey */
    char mount[96];
    char temp[512];         /* copy that must be deleted on close */
} bof_hive_handle;

static inline int bof_hive_priv(const char *name)
{
    HANDLE tok = NULL;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    int ok = 0;

    if (!ADVAPI32$OpenProcessToken(KERNEL32$GetCurrentProcess(),
                                   TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return 0;
    if (ADVAPI32$LookupPrivilegeValueA(NULL, name, &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = ADVAPI32$AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp),
                                            NULL, NULL) &&
             KERNEL32$GetLastError() == ERROR_SUCCESS;
    }
    KERNEL32$CloseHandle(tok);
    return ok;
}

static inline int bof_hive_copy(const char *src, const char *dst)
{
    unsigned char *data = NULL;
    unsigned int size = 0;
    HANDLE h;
    DWORD wrote = 0;
    int ok = -1;

    if (bof_read_file(src, &data, &size) != 0 || !data) return -1;
    h = KERNEL32$CreateFileA(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        if (KERNEL32$WriteFile(h, data, size, &wrote, NULL) && wrote == size)
            ok = 0;
        KERNEL32$CloseHandle(h);
    }
    KERNEL32$VirtualFree(data, 0, MEM_RELEASE);
    return ok;
}

/* Open a hive file.  0 on success; the caller must call bof_hive_close(). */
static inline int bof_hive_open(const char *path, bof_hive_handle *h, int quiet)
{
    LONG rc;
    char tmp[MAX_PATH];

    h->key = NULL;
    h->appkey = 0;
    h->mount[0] = 0;
    h->temp[0] = 0;
    if (!path || !path[0]) return -1;

    rc = ADVAPI32$RegLoadAppKeyA(path, &h->key, KEY_READ,
                                 REG_PROCESS_APPKEY, 0);
    if (rc == ERROR_SUCCESS && h->key) {
        h->appkey = 1;
        return 0;
    }

    /* A copy is often needed when the original is locked or read-only. */
    {
        char dir[MAX_PATH];
        DWORD n = KERNEL32$GetTempPathA(sizeof(dir), dir);
        if (n > 0 && n < sizeof(dir)) {
            bof_snprintf(tmp, sizeof(tmp), "%sadaptix_hive_%lu.hive",
                         dir, (unsigned long)KERNEL32$GetCurrentProcessId());
            if (bof_hive_copy(path, tmp) == 0) {
                bof_strncpy(h->temp, tmp, sizeof(h->temp));
                rc = ADVAPI32$RegLoadAppKeyA(tmp, &h->key, KEY_READ,
                                             REG_PROCESS_APPKEY, 0);
                if (rc == ERROR_SUCCESS && h->key) {
                    h->appkey = 1;
                    return 0;
                }
            }
        }
    }

    /* Last resort: mount the hive, which needs SeRestore/SeBackup. */
    bof_hive_priv("SeRestorePrivilege");
    bof_hive_priv("SeBackupPrivilege");
    bof_snprintf(h->mount, sizeof(h->mount), "AdaptixBOF_%lu",
                 (unsigned long)KERNEL32$GetCurrentProcessId());
    rc = ADVAPI32$RegLoadKeyA(HKEY_LOCAL_MACHINE, h->mount,
                              h->temp[0] ? h->temp : path);
    if (rc != ERROR_SUCCESS) {
        if (!quiet) {
            bof_error_win32("RegLoadAppKey/RegLoadKey", (DWORD)rc,
                            "the hive could not be opened (read access and a "
                            "writable %TEMP% are required)");
            bof_error_context("hive", path);
        }
        if (h->temp[0]) KERNEL32$DeleteFileA(h->temp);
        h->temp[0] = 0;
        return -1;
    }
    rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, h->mount, 0,
                                KEY_READ, &h->key);
    if (rc != ERROR_SUCCESS) {
        ADVAPI32$RegUnLoadKeyA(HKEY_LOCAL_MACHINE, h->mount);
        if (h->temp[0]) KERNEL32$DeleteFileA(h->temp);
        h->temp[0] = 0;
        h->mount[0] = 0;
        return -1;
    }
    return 0;
}

static inline void bof_hive_close(bof_hive_handle *h)
{
    if (h->key) {
        ADVAPI32$RegCloseKey(h->key);
        h->key = NULL;
    }
    if (!h->appkey && h->mount[0])
        ADVAPI32$RegUnLoadKeyA(HKEY_LOCAL_MACHINE, h->mount);
    if (h->temp[0]) {
        KERNEL32$DeleteFileA(h->temp);
        h->temp[0] = 0;
    }
    h->mount[0] = 0;
    h->appkey = 0;
}

/* Read one value into a caller buffer.  Returns 0 on success. */
static inline int bof_hive_value(HKEY key, const char *name, DWORD *type,
                                 BYTE *data, DWORD cap, DWORD *size)
{
    DWORD t = 0, n = cap;
    LONG rc;

    if (!cap) return -1;
    rc = ADVAPI32$RegQueryValueExA(key, name, NULL, &t, data, &n);
    if (rc != ERROR_SUCCESS) return -1;
    if (type) *type = t;
    if (size) *size = n;
    if (n < cap) data[n] = 0;
    else data[cap - 1] = 0;
    return 0;
}

/* Print a UTF-16LE buffer as UTF-8. */
static inline void bof_hive_wstr(const BYTE *data, DWORD bytes,
                                 char *out, int outsz)
{
    DWORD n = bytes / sizeof(WCHAR);
    DWORD i;
    int o = 0;

    if (outsz <= 0) return;
    for (i = 0; i < n && o < outsz - 1; i++) {
        WCHAR c = ((const WCHAR *)data)[i];
        if (c == 0) break;
        out[o++] = (c > 0 && c < 0x80) ? (char)c : '?';
    }
    out[o] = 0;
}

/* Print a value in a compact, bounded form. */
static inline void bof_hive_print_value(const char *name, DWORD type,
                                        const BYTE *data, DWORD size)
{
    char hex[3];

    BeaconPrintf(CALLBACK_OUTPUT, "    %-24s : ",
                 name && name[0] ? name : "(default)");
    switch (type) {
    case REG_SZ:
    case REG_EXPAND_SZ: {
        char s[512];
        /* Amcache mixes ANSI and UTF-16 strings under REG_SZ. */
        if (size >= 2 && data[0] != 0 && data[1] == 0) {
            bof_hive_wstr(data, size, s, sizeof(s));
        } else {
            DWORD n = size < sizeof(s) - 1 ? size : sizeof(s) - 1;
            bof_memcpy(s, data, n);
            s[n] = 0;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "%s\n", s);
        break;
    }
    case REG_MULTI_SZ: {
        char s[512];
        if (size >= 2 && data[0] != 0 && data[1] == 0)
            bof_hive_wstr(data, size, s, sizeof(s));
        else {
            DWORD n = size < sizeof(s) - 1 ? size : sizeof(s) - 1;
            bof_memcpy(s, data, n);
            s[n] = 0;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "%s\n", s);
        break;
    }
    case REG_DWORD:
        if (size >= 4) {
            DWORD v;
            bof_memcpy(&v, data, 4);
            BeaconPrintf(CALLBACK_OUTPUT, "%lu (0x%08lx)\n",
                         (unsigned long)v, (unsigned long)v);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "<short DWORD>\n");
        }
        break;
    case REG_QWORD:
        if (size >= 8) {
            unsigned long long v;
            bof_memcpy(&v, data, 8);
            BeaconPrintf(CALLBACK_OUTPUT, "%llu (0x%llx)\n", v, v);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT, "<short QWORD>\n");
        }
        break;
    case REG_BINARY: {
        DWORD i, n = size > 40 ? 40 : size;
        if (size == 8) {
            unsigned long long v;
            char when[32];
            bof_memcpy(&v, data, 8);
            bof_ft_str(v, when, sizeof(when));
            BeaconPrintf(CALLBACK_OUTPUT, "FILETIME %s (0x%llx)\n", when, v);
            break;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "binary %lu byte(s): ",
                     (unsigned long)size);
        for (i = 0; i < n; i++) {
            bof_hex(data[i], 2, hex);
            BeaconPrintf(CALLBACK_OUTPUT, "%s%s", i ? " " : "", hex);
        }
        if (size > n) BeaconPrintf(CALLBACK_OUTPUT, " ...");
        BeaconPrintf(CALLBACK_OUTPUT, "\n");
        break;
    }
    default:
        BeaconPrintf(CALLBACK_OUTPUT, "%s, %lu byte(s)\n",
                     bof_regtype(type), (unsigned long)size);
        break;
    }
}

/* Dump every value of a key (bounded).  Returns value count. */
static inline int bof_hive_dump_key(HKEY key, int maxvalues)
{
    DWORD index = 0, count = 0;

    for (;;) {
        char name[512];
        DWORD nlen = sizeof(name), type = 0, size = 0;
        BYTE data[4096];
        LONG rc;

        rc = ADVAPI32$RegEnumValueA(key, index++, name, &nlen, NULL, &type,
                                    NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (count >= (DWORD)maxvalues) {
            BeaconPrintf(CALLBACK_OUTPUT, "    ... value limit reached\n");
            break;
        }
        nlen = sizeof(name);
        size = sizeof(data);
        if (ADVAPI32$RegQueryValueExA(key, name, NULL, &type, data, &size)
            != ERROR_SUCCESS)
            continue;
        bof_hive_print_value(name, type, data, size);
        count++;
    }
    return (int)count;
}

#endif /* ADAPTIX_HIVEHELP_H */
