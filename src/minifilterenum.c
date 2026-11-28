/*
 * bof-minifilterenum
 *
 * Registered minifilter drivers with altitude and live instances, using the
 * Filter Manager user-mode API:
 *
 *   FilterFindFirst(FilterFullInformation)      filter list + frame IDs
 *   FilterInstanceFindFirst(InstanceFullInformation) per-filter instances
 *
 * For each instance the instance name, altitude and attached volume are
 * printed, so a filter that is registered but only attached to C: is easy to
 * tell apart from one watching every volume.  bof-filterdrivers is the
 * registry-only view; this is the live view.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

static void wfield(const WCHAR *base, USHORT len, USHORT off,
                   char *out, int outsz)
{
    int n, i;
    const WCHAR *w = (const WCHAR *)((const BYTE *)base + off);
    out[0] = 0;
    if (!len) return;
    n = len / (int)sizeof(WCHAR);
    if (n > outsz - 1) n = outsz - 1;
    for (i = 0; i < n; i++) {
        WCHAR c = w[i];
        out[i] = (c > 0 && c < 0x80) ? (char)c : '?';
    }
    out[n] = 0;
}

static void enum_instances(const char *filter)
{
    WCHAR wname[256];
    HANDLE ih = NULL;
    DWORD got = 0;
    BYTE buf[4096];
    HRESULT hr;
    int i, shown = 0;

    for (i = 0; filter[i] && i < 255; i++) wname[i] = (WCHAR)filter[i];
    wname[i] = 0;

    hr = FLTLIB$FilterInstanceFindFirst(wname, InstanceFullInformation,
                                        buf, sizeof(buf), &got, &ih);
    if (hr != S_OK) {
        BeaconPrintf(CALLBACK_OUTPUT, "      <no live instance: hr=0x%08lx>\n",
                     (unsigned long)hr);
        return;
    }

    for (;;) {
        INSTANCE_FULL_INFORMATION *ii = (INSTANCE_FULL_INFORMATION *)buf;
        char iname[256], alt[64], vol[1024];

        wfield((const WCHAR *)buf, ii->InstanceNameLength,
               ii->InstanceNameBufferOffset, iname, sizeof(iname));
        wfield((const WCHAR *)buf, ii->AltitudeLength,
               ii->AltitudeBufferOffset, alt, sizeof(alt));
        wfield((const WCHAR *)buf, ii->VolumeNameLength,
               ii->VolumeNameBufferOffset, vol, sizeof(vol));

        BeaconPrintf(CALLBACK_OUTPUT,
                     "      instance=%-24s altitude=%-8s volume=%s\n",
                     iname[0] ? iname : "-", alt[0] ? alt : "-",
                     vol[0] ? vol : "<unattached>");
        shown++;

        if (FLTLIB$FilterInstanceFindNext(ih, InstanceFullInformation,
                                          buf, sizeof(buf), &got) != S_OK)
            break;
        if (shown >= 64) {
            BeaconPrintf(CALLBACK_OUTPUT, "      ... instance limit reached\n");
            break;
        }
    }
    FLTLIB$FilterInstanceFindClose(ih);
}

void go(char *args, int alen)
{
    HANDLE find = NULL;
    DWORD got = 0;
    BYTE buf[4096];
    HRESULT hr;
    int filters = 0, instances = 0;
    (void)args; (void)alen;

    hr = FLTLIB$FilterFindFirst(FilterFullInformation, buf, sizeof(buf),
                                &got, &find);
    if (hr != S_OK) {
        bof_error_hresult("FilterFindFirst", hr,
                          "the Filter Manager is unavailable or access was denied");
        bof_error_num("last_err", (unsigned long long)KERNEL32$GetLastError());
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] try bof-filterdrivers for the registry-only view\n");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ live minifilters ================\n");
    for (;;) {
        FILTER_FULL_INFORMATION *fi = (FILTER_FULL_INFORMATION *)buf;
        char name[256];
        int n = fi->FilterNameLength / sizeof(WCHAR);
        int i;

        if (n > 255) n = 255;
        for (i = 0; i < n; i++) name[i] = (char)fi->FilterNameBuffer[i];
        name[n] = 0;

        BeaconPrintf(CALLBACK_OUTPUT,
                     "\n[%s]  frame=%lu  instances=%lu\n",
                     name[0] ? name : "(unnamed)",
                     (unsigned long)fi->FrameID,
                     (unsigned long)fi->NumberOfInstances);
        if (fi->NumberOfInstances)
            enum_instances(name);
        filters++;
        instances += (int)fi->NumberOfInstances;

        if (FLTLIB$FilterFindNext(find, FilterFullInformation, buf,
                                  sizeof(buf), &got) != S_OK)
            break;
        if (filters >= 200) {
            BeaconPrintf(CALLBACK_OUTPUT, "\n[*] filter limit reached\n");
            break;
        }
    }
    FLTLIB$FilterFindClose(find);

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] %d minifilter(s), %d live instance(s)\n",
                 filters, instances);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] altitude order defines who sees I/O first; a low-altitude "
                 "unknown filter is worth investigating\n");
}
