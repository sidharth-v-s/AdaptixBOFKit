/*
 * AdaptixBOFKit - object-manager directory helpers.
 *
 * NtOpenDirectoryObject/NtQueryDirectoryObject let a user-mode BOF walk the
 * NT namespace (\Device, \BaseNamedObjects, \Callback, \Sessions, ...) without
 * a driver.  Output is bounded and recursion is depth-limited.
 */
#ifndef ADAPTIX_OBJHELP_H
#define ADAPTIX_OBJHELP_H

#include <windows.h>
#include "bofdefs.h"
#include "helpers.h"

#ifndef STATUS_NO_MORE_ENTRIES
#define STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001AL)
#endif
#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005L)
#endif
#ifndef DIRECTORY_QUERY
#define DIRECTORY_QUERY 0x0001
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} BOF_USTR;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    BOF_USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} BOF_OA;

typedef struct {
    BOF_USTR Name;
    BOF_USTR TypeName;
} BOF_ODI;

static inline void bof_ustr_to_a(const BOF_USTR *u, char *out, int outsz)
{
    int n, i;
    out[0] = 0;
    if (!u || !u->Buffer || !u->Length) return;
    n = u->Length / 2;
    if (n > outsz - 1) n = outsz - 1;
    for (i = 0; i < n; i++) {
        wchar_t c = u->Buffer[i];
        out[i] = (c > 0 && c < 0x80) ? (char)c : '?';
    }
    out[n] = 0;
}

/* Open an NT object-manager directory.  Path uses a leading backslash. */
static inline NTSTATUS bof_obj_open(const char *path, HANDLE *out)
{
    wchar_t w[1024];
    BOF_USTR name;
    BOF_OA oa;
    int i;

    *out = NULL;
    for (i = 0; i < 1023 && path[i]; i++) w[i] = (wchar_t)(unsigned char)path[i];
    w[i] = 0;
    name.Length = (USHORT)(i * 2);
    name.MaximumLength = (USHORT)((i + 1) * 2);
    name.Buffer = w;

    bof_memzero(&oa, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &name;
    oa.Attributes = 0x00000040; /* OBJ_CASE_INSENSITIVE */

    return NTDLL$NtOpenDirectoryObject(out, DIRECTORY_QUERY, &oa);
}

/* List one directory.  Returns entries printed or -1. */
static inline int bof_obj_list(const char *path, int depth, int maxdepth,
                               int *budget)
{
    HANDLE h = NULL;
    NTSTATUS st;
    ULONG ctx = 0;
    int shown = 0;
    BYTE buf[4096];

    if (*budget <= 0) return 0;
    st = bof_obj_open(path, &h);
    if (st < 0 || !h) {
        bof_error_ntstatus("NtOpenDirectoryObject", st,
                           "cannot open this object-manager directory");
        bof_error_context("path", path);
        return -1;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s]\n", path);
    for (;;) {
        ULONG need = 0;
        BOF_ODI *di;
        char name[512], type[128];

        bof_memzero(buf, sizeof(buf));
        st = NTDLL$NtQueryDirectoryObject(h, buf, sizeof(buf), TRUE,
                                          ctx == 0, &ctx, &need);
        if (st == STATUS_NO_MORE_ENTRIES) break;
        if (st < 0) {
            if (st != STATUS_BUFFER_OVERFLOW)
                bof_error_ntstatus("NtQueryDirectoryObject", st,
                                   "directory enumeration stopped");
            break;
        }
        di = (BOF_ODI *)buf;
        bof_ustr_to_a(&di->Name, name, sizeof(name));
        bof_ustr_to_a(&di->TypeName, type, sizeof(type));
        if (!name[0]) continue;
        if (bof_strcmp(name, ".") == 0 || bof_strcmp(name, "..") == 0)
            continue;
        if (shown >= *budget) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... output budget reached\n");
            break;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "  %-40s %s\n", name,
                     type[0] ? type : "-");
        shown++;
        (*budget)--;

        if (depth < maxdepth && bof_stricmp(type, "Directory") == 0) {
            char child[1024];
            if (bof_strcmp(path, "\\") == 0)
                bof_snprintf(child, sizeof(child), "\\%s", name);
            else
                bof_snprintf(child, sizeof(child), "%s\\%s", path, name);
            bof_obj_list(child, depth + 1, maxdepth, budget);
        }
    }

    NTDLL$NtClose(h);
    return shown;
}

#endif /* ADAPTIX_OBJHELP_H */
