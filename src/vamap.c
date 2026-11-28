/*
 * bof-vamap <pid> [filter] [max]              (pid 0 = current process)
 *
 * Full virtual-address-space map of a process.  Unlike bof-enumrwx this
 * shows every committed/reserved region with type, state and protection, and
 * resolves image/mapped regions to a file name.
 *
 * filter: all (default), rwx, image, mapped, private
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static const char *state_name(DWORD s)
{
    switch (s) {
    case MEM_COMMIT:  return "commit";
    case MEM_RESERVE: return "reserve";
    case MEM_FREE:    return "free";
    }
    return "?";
}

static const char *type_name(DWORD t)
{
    switch (t) {
    case MEM_IMAGE:   return "image";
    case MEM_MAPPED:  return "mapped";
    case MEM_PRIVATE: return "private";
    }
    return "-";
}

static void protect_name(DWORD p, char *out, int outsz)
{
    const char *s;
    switch (p & 0xff) {
    case PAGE_NOACCESS:          s = "NOACCESS"; break;
    case PAGE_READONLY:          s = "R"; break;
    case PAGE_READWRITE:         s = "RW"; break;
    case PAGE_WRITECOPY:         s = "WC"; break;
    case PAGE_EXECUTE:           s = "X"; break;
    case PAGE_EXECUTE_READ:      s = "RX"; break;
    case PAGE_EXECUTE_READWRITE: s = "RWX"; break;
    case PAGE_EXECUTE_WRITECOPY: s = "XWC"; break;
    default:                     s = "?"; break;
    }
    bof_strncpy(out, s, outsz);
    if (p & PAGE_GUARD) bof_strncat(out, "|GUARD", outsz - bof_strlen(out) - 1);
    if (p & PAGE_NOCACHE) bof_strncat(out, "|NOCACHE", outsz - bof_strlen(out) - 1);
    if (p & PAGE_WRITECOMBINE) bof_strncat(out, "|WC", outsz - bof_strlen(out) - 1);
}

void go(char *args, int alen)
{
    datap parser;
    int pid, max = 600;
    char *filter;
    int flen;
    HANDLE hp;
    ULONG_PTR addr = 0;
    int shown = 0, regions = 0;
    int want_rwx = 0, want_image = 0, want_mapped = 0, want_private = 0;

    BeaconDataParse(&parser, args, alen);
    pid = BeaconDataInt(&parser);
    filter = BeaconDataExtract(&parser, &flen);
    max = BeaconDataInt(&parser);
    if (!filter || !filter[0]) filter = "all";
    if (max <= 0 || max > 100000) max = 600;
    want_rwx = bof_stricmp(filter, "rwx") == 0;
    want_image = bof_stricmp(filter, "image") == 0;
    want_mapped = bof_stricmp(filter, "mapped") == 0;
    want_private = bof_stricmp(filter, "private") == 0;
    if (!want_rwx && !want_image && !want_mapped && !want_private &&
        bof_stricmp(filter, "all") != 0) {
        BeaconPrintf(CALLBACK_ERROR,
                     "usage: vamap <pid> [all|rwx|image|mapped|private] [max]\n");
        return;
    }
    if (pid <= 0) {
        /* 0 means "the process this BOF is running in". */
        pid = (int)KERNEL32$GetCurrentProcessId();
    }

    hp = KERNEL32$OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                              FALSE, (DWORD)pid);
    if (!hp) {
        bof_error_win32("OpenProcess", KERNEL32$GetLastError(),
                        "address-space queries need PROCESS_QUERY_INFORMATION");
        bof_error_num("pid", (unsigned long long)pid);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ VAD map: PID %d ================\n", pid);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "  %-18s %-10s %-8s %-9s %-12s %s\n",
                 "Base", "Size", "State", "Type", "Protect", "File");

    while (addr < (ULONG_PTR)0x7fffffffffffULL && shown < max) {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T got;
        int match = 1;
        char prot[64], file[512];

        got = KERNEL32$VirtualQueryEx(hp, (LPCVOID)addr, &mbi, sizeof(mbi));
        if (!got) break;
        regions++;

        if (mbi.State == MEM_FREE) {
            if (mbi.RegionSize > (SIZE_T)((ULONG_PTR)0x7fffffffffffULL - addr))
                break;
            addr += mbi.RegionSize ? mbi.RegionSize : 0x1000;
            continue;
        }

        if (want_rwx) {
            DWORD p = mbi.Protect & 0xff;
            match = (p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY ||
                     (p == PAGE_READWRITE && (mbi.Protect & PAGE_GUARD) == 0 &&
                      (mbi.Protect & 0x100 /* PAGE_EXECUTE */)));
            /* PAGE_READWRITE itself is not executable; only explicit RWX/XWC. */
            match = (p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY);
        } else if (want_image) {
            match = (mbi.Type == MEM_IMAGE);
        } else if (want_mapped) {
            match = (mbi.Type == MEM_MAPPED);
        } else if (want_private) {
            match = (mbi.Type == MEM_PRIVATE);
        }

        if (match) {
            protect_name(mbi.Protect, prot, sizeof(prot));
            file[0] = 0;
            if (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED) {
                if (!PSAPI$GetMappedFileNameA(hp, mbi.BaseAddress, file,
                                              sizeof(file)))
                    file[0] = 0;
            }
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  0x%016llx 0x%08llx %-8s %-9s %-12s %s\n",
                         (unsigned long long)(ULONG_PTR)mbi.BaseAddress,
                         (unsigned long long)mbi.RegionSize,
                         state_name(mbi.State), type_name(mbi.Type), prot,
                         file[0] ? file : "-");
            shown++;
        }

        if (mbi.RegionSize > (SIZE_T)((ULONG_PTR)0x7fffffffffffULL - addr))
            break;
        addr += mbi.RegionSize ? mbi.RegionSize : 0x1000;
    }

    KERNEL32$CloseHandle(hp);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d region(s) shown / %d region(s) examined%s\n",
                 shown, regions, shown >= max ? " (limit reached)" : "");
}
