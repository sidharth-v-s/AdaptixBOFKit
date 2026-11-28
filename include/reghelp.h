/*
 * AdaptixBOFKit - small registry dump helpers.
 *
 * These keep the forensic/recon BOFs free of repetitive RegEnum* code.  The
 * output is intentionally bounded: very large binary values are truncated.
 */
#ifndef ADAPTIX_REGHELP_H
#define ADAPTIX_REGHELP_H

#include <windows.h>
#include "bofdefs.h"
#include "helpers.h"

static inline void bof_reg_print_hex(const BYTE *p, DWORD n, int max)
{
    DWORD i;
    char h[3];
    if (n > (DWORD)max) n = (DWORD)max;
    for (i = 0; i < n; i++) {
        bof_hex(p[i], 2, h);
        BeaconPrintf(CALLBACK_OUTPUT, "%s%s", i ? " " : "", h);
    }
    if (n == (DWORD)max) BeaconPrintf(CALLBACK_OUTPUT, " ...");
}

static inline void bof_reg_print_multi(const char *data, DWORD size)
{
    DWORD off = 0;
    while (off < size) {
        const char *s = data + off;
        int n = bof_strlen(s);
        if (n == 0) {
            off++;
            continue;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "      %s\n", s);
        off += (DWORD)n + 1;
    }
}

/* Print every value under root\subkey.  Returns value count or -1. */
static inline int bof_reg_dump_values(HKEY root, const char *subkey, int max)
{
    HKEY key = NULL;
    DWORD index = 0, count = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(root, subkey, 0,
                                KEY_READ | 0x0100 /* KEY_WOW64_64KEY */, &key);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("RegOpenKeyEx", (DWORD)rc,
                        "cannot read the requested registry key");
        bof_error_context("key", subkey);
        return -1;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[%s]\n", subkey);
    for (;;) {
        char name[512];
        DWORD nlen = sizeof(name), type = 0, size = 0;
        BYTE data[2048];

        rc = ADVAPI32$RegEnumValueA(key, index++, name, &nlen, NULL, &type,
                                    data, &size);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) {
            bof_error_win32("RegEnumValue", (DWORD)rc,
                            "value enumeration stopped early");
            bof_error_context("key", subkey);
            break;
        }
        if (count >= (DWORD)max) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... value limit reached\n");
            break;
        }
        size = sizeof(data);
        if (ADVAPI32$RegQueryValueExA(key, name, NULL, &type, data, &size)
            != ERROR_SUCCESS)
            continue;

        BeaconPrintf(CALLBACK_OUTPUT, "  %-36s : ", name[0] ? name : "(default)");
        switch (type) {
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
        case REG_SZ:
        case REG_EXPAND_SZ:
            if (size) {
                data[size < sizeof(data) ? size : sizeof(data) - 1] = 0;
                BeaconPrintf(CALLBACK_OUTPUT, "%s\n", (char *)data);
            } else {
                BeaconPrintf(CALLBACK_OUTPUT, "\n");
            }
            break;
        case REG_MULTI_SZ:
            BeaconPrintf(CALLBACK_OUTPUT, "\n");
            bof_reg_print_multi((const char *)data, size);
            break;
        case REG_BINARY:
            BeaconPrintf(CALLBACK_OUTPUT, "binary %lu byte(s): ",
                         (unsigned long)size);
            bof_reg_print_hex(data, size, 64);
            BeaconPrintf(CALLBACK_OUTPUT, "\n");
            break;
        default:
            BeaconPrintf(CALLBACK_OUTPUT, "%s, %lu byte(s)\n",
                         bof_regtype(type), (unsigned long)size);
            break;
        }
        count++;
    }

    ADVAPI32$RegCloseKey(key);
    BeaconPrintf(CALLBACK_OUTPUT, "\n");
    return (int)count;
}

/* Read a DWORD.  Returns 0 on success. */
static inline int bof_reg_dword(HKEY root, const char *subkey, const char *value,
                                DWORD *out)
{
    HKEY key = NULL;
    DWORD type = 0, size = sizeof(DWORD);
    LONG rc;

    *out = 0;
    rc = ADVAPI32$RegOpenKeyExA(root, subkey, 0, KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) return -1;
    rc = ADVAPI32$RegQueryValueExA(key, value, NULL, &type, (BYTE *)out, &size);
    ADVAPI32$RegCloseKey(key);
    return (rc == ERROR_SUCCESS && type == REG_DWORD && size >= 4) ? 0 : -1;
}

/* Read a string.  Returns 0 on success. */
static inline int bof_reg_str(HKEY root, const char *subkey, const char *value,
                              char *out, int outsz)
{
    HKEY key = NULL;
    DWORD type = 0, size = (DWORD)outsz;
    LONG rc;

    if (outsz <= 0) return -1;
    out[0] = 0;
    rc = ADVAPI32$RegOpenKeyExA(root, subkey, 0, KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) return -1;
    rc = ADVAPI32$RegQueryValueExA(key, value, NULL, &type, (BYTE *)out, &size);
    ADVAPI32$RegCloseKey(key);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
        return -1;
    out[outsz - 1] = 0;
    return 0;
}

/* Dump subkeys (names only) under root\subkey.  Returns count or -1. */
static inline int bof_reg_list_subkeys(HKEY root, const char *subkey,
                                       int max, int with_sep)
{
    HKEY key = NULL;
    DWORD index = 0, count = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(root, subkey, 0, KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("RegOpenKeyEx", (DWORD)rc,
                        "cannot enumerate the requested registry key");
        bof_error_context("key", subkey);
        return -1;
    }
    for (;;) {
        char name[512];
        DWORD nlen = sizeof(name);
        rc = ADVAPI32$RegEnumKeyExA(key, index++, name, &nlen, NULL, NULL,
                                    NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (count >= (DWORD)max) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... subkey limit reached\n");
            break;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "  %s%s\n", name,
                     with_sep ? "\\" : "");
        count++;
    }
    ADVAPI32$RegCloseKey(key);
    return (int)count;
}

#endif /* ADAPTIX_REGHELP_H */
