/*
 * wallpaper-enum - enumerate the desktop wallpaper per monitor through the
 * IDesktopWallpaper COM interface, with registry fallback.
 *
 * Useful for understanding the user's desktop context before screenshots
 * and for fingerprinting managed/enterprise desktop configurations.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const CLSID bof_clsid_desktop_wallpaper =
    {0xC2CF3110, 0x460E, 0x4fc1, {0xB9, 0xD0, 0x8A, 0x1C, 0x0C, 0x9C, 0xC4, 0xBD}};
static const IID bof_iid_desktop_wallpaper =
    {0xB92B56A9, 0x8B55, 0x4E14, {0x9A, 0x89, 0x01, 0x99, 0xBB, 0xB6, 0xF9, 0x3B}};

/* IDesktopWallpaper ABI slots after IUnknown:
 * 3 SetWallpaper, 4 GetWallpaper, 5 GetMonitorDevicePathAt,
 * 6 GetMonitorDevicePathCount, 7 GetMonitorRECT, 8 SetBackgroundColor,
 * 9 GetBackgroundColor, 10 SetPosition, 11 GetPosition, 12 SetSlideshow,
 * 13 GetSlideshow, 14 SetSlideshowOptions, 15 GetSlideshowOptions,
 * 16 AdvanceSlideshow, 17 GetStatus, 18 Enable.
 */
typedef ULONG (STDMETHODCALLTYPE *fn_rel)(void *);
typedef HRESULT (STDMETHODCALLTYPE *fn_getwall)(void *, LPCWSTR, LPWSTR *);
typedef HRESULT (STDMETHODCALLTYPE *fn_count)(void *, UINT *);
typedef HRESULT (STDMETHODCALLTYPE *fn_at)(void *, UINT, LPWSTR *);
typedef HRESULT (STDMETHODCALLTYPE *fn_rect)(void *, LPCWSTR, RECT *);
typedef HRESULT (STDMETHODCALLTYPE *fn_color)(void *, COLORREF *);
typedef HRESULT (STDMETHODCALLTYPE *fn_pos)(void *, int *);
typedef HRESULT (STDMETHODCALLTYPE *fn_status)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *fn_opts)(void *, DWORD *, UINT *);

#define DW_VFN(obj, idx, type) ((type)(*(void ***)(obj))[(idx)])

#define BOF_DWPOS_CENTER  0
#define BOF_DWPOS_TILE    1
#define BOF_DWPOS_STRETCH 2
#define BOF_DWPOS_FIT     3
#define BOF_DWPOS_FILL    4
#define BOF_DWPOS_SPAN    5

#define BOF_DSS_ENABLED                   0x1
#define BOF_DSS_SLIDESHOW                 0x2
#define BOF_DSS_DISABLED_BY_REMOTE_SESSION 0x4

static const char *pos_name(int p)
{
    switch (p) {
    case BOF_DWPOS_CENTER:  return "Center";
    case BOF_DWPOS_TILE:    return "Tile";
    case BOF_DWPOS_STRETCH: return "Stretch";
    case BOF_DWPOS_FIT:     return "Fit";
    case BOF_DWPOS_FILL:    return "Fill";
    case BOF_DWPOS_SPAN:    return "Span";
    }
    return "?";
}

static void show_status(DWORD s)
{
    BeaconPrintf(CALLBACK_OUTPUT, "  Slideshow   :");
    if (s & BOF_DSS_SLIDESHOW) BeaconPrintf(CALLBACK_OUTPUT, " slideshow");
    if (s & BOF_DSS_ENABLED)   BeaconPrintf(CALLBACK_OUTPUT, " enabled");
    if (s & BOF_DSS_DISABLED_BY_REMOTE_SESSION)
        BeaconPrintf(CALLBACK_OUTPUT, " disabled-by-remote-session");
    if (!s) BeaconPrintf(CALLBACK_OUTPUT, " disabled");
    BeaconPrintf(CALLBACK_OUTPUT, " (0x%lx)\n", (unsigned long)s);
}

static void registry_fallback(void)
{
    char value[1024], style[64], tile[64];

    BeaconPrintf(CALLBACK_OUTPUT, "\n[registry view]\n");
    if (bof_reg_str(HKEY_CURRENT_USER, "Control Panel\\Desktop", "WallPaper",
                    value, sizeof(value)) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  WallPaper      : %s\n", value);
    else
        BeaconPrintf(CALLBACK_OUTPUT, "  WallPaper      : <not set>\n");

    if (bof_reg_str(HKEY_CURRENT_USER, "Control Panel\\Desktop", "WallpaperStyle",
                    style, sizeof(style)) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  WallpaperStyle : %s\n", style);
    if (bof_reg_str(HKEY_CURRENT_USER, "Control Panel\\Desktop", "TileWallpaper",
                    tile, sizeof(tile)) == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  TileWallpaper  : %s\n", tile);
}

void go(char *args, int alen)
{
    void *dw = NULL;
    HRESULT hr, init_hr;
    int did_init = 0;

    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "[*] Desktop wallpaper inventory\n");

    init_hr = OLE32$CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(init_hr)) did_init = 1;
    else if (init_hr != RPC_E_CHANGED_MODE) {
        BeaconPrintf(CALLBACK_ERROR,
                     "[!] CoInitializeEx failed: 0x%08lx\n",
                     (unsigned long)init_hr);
        registry_fallback();
        return;
    }

    hr = OLE32$CoCreateInstance(&bof_clsid_desktop_wallpaper, NULL, CLSCTX_ALL,
                                &bof_iid_desktop_wallpaper, &dw);
    if (FAILED(hr) || !dw) {
        BeaconPrintf(CALLBACK_ERROR,
                     "[!] IDesktopWallpaper activation failed: 0x%08lx\n",
                     (unsigned long)hr);
        registry_fallback();
        if (did_init) OLE32$CoUninitialize();
        return;
    }

    {
        UINT count = 0, i;
        if (SUCCEEDED(DW_VFN(dw, 6, fn_count)(dw, &count))) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "[*] Monitors: %lu\n", (unsigned long)count);
            for (i = 0; i < count; i++) {
                LPWSTR id = NULL;
                LPWSTR wall = NULL;
                RECT rect;
                char sid[512], wall_a[1024];

                if (FAILED(DW_VFN(dw, 5, fn_at)(dw, i, &id)) || !id)
                    continue;

                bof_memzero(&rect, sizeof(rect));
                DW_VFN(dw, 7, fn_rect)(dw, id, &rect);

                sid[0] = 0;
                bof_w2a(id, sid, sizeof(sid));

                wall_a[0] = 0;
                if (SUCCEEDED(DW_VFN(dw, 4, fn_getwall)(dw, id, &wall)) && wall)
                    bof_w2a(wall, wall_a, sizeof(wall_a));

                BeaconPrintf(CALLBACK_OUTPUT,
                             "\nMonitor %lu\n  Device    : %s\n"
                             "  Rect      : %ld,%ld - %ldx%ld\n"
                             "  Wallpaper : %s\n",
                             (unsigned long)i, sid,
                             (long)rect.left, (long)rect.top,
                             (long)(rect.right - rect.left),
                             (long)(rect.bottom - rect.top),
                             wall_a[0] ? wall_a : "-");

                if (wall) OLE32$CoTaskMemFree(wall);
                OLE32$CoTaskMemFree(id);
            }
        } else {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "[!] GetMonitorDevicePathCount failed: 0x%08lx\n",
                         (unsigned long)hr);
        }
    }

    {
        LPWSTR all = NULL;
        char all_a[1024];
        all_a[0] = 0;
        if (SUCCEEDED(DW_VFN(dw, 4, fn_getwall)(dw, NULL, &all)) && all)
            bof_w2a(all, all_a, sizeof(all_a));
        BeaconPrintf(CALLBACK_OUTPUT,
                     "\n[*] Global wallpaper: %s\n", all_a[0] ? all_a : "-");
        if (all) OLE32$CoTaskMemFree(all);
    }

    {
        int pos = BOF_DWPOS_FILL;
        COLORREF color = 0;
        DWORD status = 0;
        DWORD opts = 0;
        UINT tick = 0;

        if (SUCCEEDED(DW_VFN(dw, 11, fn_pos)(dw, &pos)))
            BeaconPrintf(CALLBACK_OUTPUT, "  Position    : %s (%d)\n",
                         pos_name(pos), pos);
        if (SUCCEEDED(DW_VFN(dw, 9, fn_color)(dw, &color)))
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  Background  : #%02X%02X%02X\n",
                         GetRValue(color), GetGValue(color), GetBValue(color));
        if (SUCCEEDED(DW_VFN(dw, 17, fn_status)(dw, &status)))
            show_status(status);
        if (SUCCEEDED(DW_VFN(dw, 15, fn_opts)(dw, &opts, &tick)))
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  Slide opts  : 0x%lx  tick=%lu ms\n",
                         (unsigned long)opts, (unsigned long)tick);
    }

    DW_VFN(dw, 2, fn_rel)(dw);
    if (did_init) OLE32$CoUninitialize();

    registry_fallback();
}
