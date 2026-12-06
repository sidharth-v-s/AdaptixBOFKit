/*
 * bof-gpoedit <HKCU|HKLM|HKU> <policy-subkey> <value> <type> <data>
 *
 * Edit a local Group Policy registry setting (the same keys that gpedit.msc
 * writes).  Types: sz, expand, dword, delete.  Examples:
 *
 *   gpoedit HKLM SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU NoAutoUpdate dword 0
 *   gpoedit HKCU Software\Policies\Microsoft\Windows\Explorer NoWindowsTips sz 1
 *   gpoedit HKLM SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU NoAutoUpdate delete -
 *
 * This edits the *local* policy store only.  Domain GPOs live in SYSVOL and
 * are normally changed through GPMC/ADMX; use the AD tools for those.  Run
 * bof-gpoforcepush afterwards to apply the change.
 *
 * Writing under SOFTWARE\Policies requires admin for HKLM.  The BOF reports
 * the exact key/value it changed so the operator can revert it.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static int is_policy_path(const char *p)
{
    if (!p) return 0;
    return (bof_strstr(p, "\\Policies\\") != NULL ||
            bof_strncmp(p, "Policies\\", 9) == 0 ||
            bof_strncmp(p, "Software\\Policies\\", 18) == 0);
}

void go(char *args, int alen)
{
    datap parser;
    char *hivearg, *path, *value, *type, *data;
    int hlen = 0, plen = 0, vlen = 0, tlen = 0, dlen = 0;
    HKEY root, key = NULL;
    DWORD disp = 0;
    LONG rc;

    BeaconDataParse(&parser, args, alen);
    hivearg = BeaconDataExtract(&parser, &hlen);
    path    = BeaconDataExtract(&parser, &plen);
    value   = BeaconDataExtract(&parser, &vlen);
    type    = BeaconDataExtract(&parser, &tlen);
    data    = BeaconDataExtract(&parser, &dlen);

    if (!hivearg || !path || !value || !type || !data) {
        BeaconPrintf(CALLBACK_ERROR,
                     "usage: gpoedit <HKCU|HKLM> <subkey> <value> <sz|expand|dword|delete> <data>\n");
        return;
    }

    root = bof_hive(hivearg);
    if (!is_policy_path(path))
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[!] path does not look like a policy key (\\Policies\\ missing)\n");

    if (bof_stricmp(type, "delete") == 0) {
        rc = ADVAPI32$RegOpenKeyExA(root, path, 0, KEY_SET_VALUE | 0x0100, &key);
        if (rc != ERROR_SUCCESS) {
            bof_error_win32("RegOpenKeyEx", (DWORD)rc,
                            "cannot open the policy key for delete");
            return;
        }
        rc = ADVAPI32$RegDeleteValueA(key, value);
        ADVAPI32$RegCloseKey(key);
        if (rc == ERROR_SUCCESS)
            BeaconPrintf(CALLBACK_OUTPUT, "[+] deleted %s\\%s\\%s\n",
                         hivearg, path, value);
        else
            bof_error_win32("RegDeleteValue", (DWORD)rc,
                            "the policy value was not deleted");
        return;
    }

    rc = ADVAPI32$RegCreateKeyExA(root, path, 0, NULL, 0,
                                  KEY_SET_VALUE | 0x0100, NULL, &key, &disp);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("RegCreateKeyEx", (DWORD)rc,
                        "cannot create/open the policy key; admin may be required");
        return;
    }

    if (bof_stricmp(type, "dword") == 0) {
        DWORD d = (DWORD)bof_atoi(data);
        rc = ADVAPI32$RegSetValueExA(key, value, 0, REG_DWORD,
                                     (const BYTE *)&d, sizeof(d));
        if (rc == ERROR_SUCCESS)
            BeaconPrintf(CALLBACK_OUTPUT, "[+] %s\\%s\\%s = %lu (REG_DWORD)\n",
                         hivearg, path, value, (unsigned long)d);
    } else if (bof_stricmp(type, "expand") == 0) {
        DWORD n = (DWORD)(bof_strlen(data) + 1);
        rc = ADVAPI32$RegSetValueExA(key, value, 0, REG_EXPAND_SZ,
                                     (const BYTE *)data, n);
        if (rc == ERROR_SUCCESS)
            BeaconPrintf(CALLBACK_OUTPUT, "[+] %s\\%s\\%s = \"%s\" (REG_EXPAND_SZ)\n",
                         hivearg, path, value, data);
    } else {
        DWORD n = (DWORD)(bof_strlen(data) + 1);
        rc = ADVAPI32$RegSetValueExA(key, value, 0, REG_SZ,
                                     (const BYTE *)data, n);
        if (rc == ERROR_SUCCESS)
            BeaconPrintf(CALLBACK_OUTPUT, "[+] %s\\%s\\%s = \"%s\" (REG_SZ)\n",
                         hivearg, path, value, data);
    }

    ADVAPI32$RegCloseKey(key);
    if (rc != ERROR_SUCCESS) {
        bof_error_win32("RegSetValueEx", (DWORD)rc,
                        "the policy value could not be written");
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] local policy changed; run bof-gpoforcepush to apply it\n");
}
