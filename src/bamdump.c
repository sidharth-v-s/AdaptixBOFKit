/*
 * bof-bamdump
 *
 * Background Activity Moderator (BAM) and Desktop Activity Moderator (DAM)
 * execution history.
 *
 * Windows stores one registry value per executed binary under:
 *
 *   HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>
 *   HKLM\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\<SID>
 *
 * (older builds omit the "State" component).  The value name is the device
 * path of the image, and the first 8 data bytes are a FILETIME with the last
 * execution time.  BAM exists for every user on Windows 10; DAM mainly
 * records desktop/UWP activity.
 *
 * This is one of the few artifacts that still gives an execution timestamp
 * when Prefetch is disabled or has been cleaned.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define BAM_BASES 4

static void resolve_sid(const char *sidstr, char *out, int outsz)
{
    PSID sid = NULL;
    char name[256], domain[256];
    DWORD nlen = sizeof(name), dlen = sizeof(domain);
    SID_NAME_USE use;

    bof_strncpy(out, sidstr, outsz);
    if (!ADVAPI32$ConvertStringSidToSidA(sidstr, &sid) || !sid) return;
    if (ADVAPI32$LookupAccountSidA(NULL, sid, name, &nlen,
                                   domain, &dlen, &use) && name[0]) {
        if (domain[0])
            bof_snprintf(out, outsz, "%s\\%s", domain, name);
        else
            bof_strncpy(out, name, outsz);
    }
    KERNEL32$LocalFree(sid);
}

static int dump_user(HKEY users, const char *sidstr, const char *source)
{
    HKEY key = NULL;
    DWORD index = 0;
    int entries = 0, others = 0;
    LONG rc;
    char who[256];

    rc = ADVAPI32$RegOpenKeyExA(users, sidstr, 0, KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) return 0;

    resolve_sid(sidstr, who, sizeof(who));
    BeaconPrintf(CALLBACK_OUTPUT, "\n[%s] %s\\%s\n", source, sidstr, who);
    for (;;) {
        char name[1024];
        BYTE data[512];
        DWORD nlen = sizeof(name), type = 0, size = sizeof(data);
        unsigned long long ft;
        char when[32];

        rc = ADVAPI32$RegEnumValueA(key, index++, name, &nlen, NULL, &type,
                                    data, &size);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (type != REG_BINARY || size < 8) {
            others++;
            continue;
        }
        bof_memcpy(&ft, data, 8);
        if (!ft) {
            BeaconPrintf(CALLBACK_OUTPUT, "  %-70s  <zero timestamp>\n", name);
            entries++;
            continue;
        }
        bof_ft_str(ft, when, sizeof(when));
        BeaconPrintf(CALLBACK_OUTPUT, "  %-70s  %s UTC\n", name, when);
        entries++;
        if (entries >= 512) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... entry limit reached\n");
            break;
        }
    }
    ADVAPI32$RegCloseKey(key);
    if (!entries)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no execution records)\n");
    if (others)
        BeaconPrintf(CALLBACK_OUTPUT, "  (%d non-timestamp value(s) skipped)\n",
                     others);
    return entries;
}

static int dump_base(const char *base)
{
    HKEY key = NULL;
    DWORD index = 0;
    int users = 0, total = 0;
    LONG rc;

    rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, base, 0,
                                KEY_READ | 0x0100, &key);
    if (rc != ERROR_SUCCESS) {
        BeaconPrintf(CALLBACK_OUTPUT, "[%s]\n  <not present> (rc=%ld)\n",
                     base, (long)rc);
        return 0;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[%s]\n", base);
    for (;;) {
        char sid[256];
        DWORD slen = sizeof(sid);

        rc = ADVAPI32$RegEnumKeyExA(key, index++, sid, &slen, NULL, NULL,
                                    NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) break;
        if (bof_strncmp(sid, "S-1-", 4) != 0) continue;
        total += dump_user(key, sid, base);
        users++;
    }
    ADVAPI32$RegCloseKey(key);
    if (!users)
        BeaconPrintf(CALLBACK_OUTPUT, "  (no per-user settings)\n");
    return total;
}

void go(char *args, int alen)
{
    static const char *bases[BAM_BASES] = {
        "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings",
        "SYSTEM\\CurrentControlSet\\Services\\dam\\UserSettings",
    };
    int i, total = 0;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ BAM / DAM execution history ================\n");
    for (i = 0; i < BAM_BASES; i++)
        total += dump_base(bases[i]);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d execution record(s); timestamps are UTC and mark the "
                 "last execution seen by BAM/DAM\n", total);
    if (!total)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "    no records: the service may be disabled, the build "
                     "may not keep BAM, or the key is not readable\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] BAM is user-scoped; SYSTEM and service launches do not "
                 "appear here, use bof-prefetchlist for those\n");
}
