/*
 * com-probe <clsid|progid> - report whether a COM class is registered and
 * can actually be instantiated in the current security context.
 *
 * Useful before choosing a COM hijack/activation target: it distinguishes
 * "registered but not activatable" from "activatable now".
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static const IID bof_iid_iclassfactory =
    {0x00000001, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const IID bof_iid_iunknown =
    {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const IID bof_iid_idispatch =
    {0x00020400, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

typedef ULONG (STDMETHODCALLTYPE *fn_rel)(void *);
typedef HRESULT (STDMETHODCALLTYPE *fn_qi)(void *, const IID *, void **);

static void obj_release(void *obj)
{
    if (obj) ((fn_rel)(*(void ***)obj)[2])(obj);
}

static const char *hr_name(HRESULT hr)
{
    switch ((unsigned long)hr) {
    case 0x00000000: return "S_OK";
    case 0x00000001: return "S_FALSE";
    case 0x80004002: return "E_NOINTERFACE";
    case 0x80004005: return "E_FAIL";
    case 0x80040154: return "REGDB_E_CLASSNOTREG";
    case 0x800401F3: return "CO_E_CLASSSTRING";
    case 0x800401F0: return "CO_E_NOTINITIALIZED";
    case 0x80070005: return "E_ACCESSDENIED";
    case 0x80080005: return "CO_E_SERVER_EXEC_FAILURE";
    case 0x80010106: return "RPC_E_CHANGED_MODE";
    case 0x80040155: return "REGDB_E_IIDNOTREG";
    case 0x800401FD: return "CO_E_OBJNOTCONNECTED";
    }
    return NULL;
}

static void print_hr(const char *label, HRESULT hr)
{
    const char *name = hr_name(hr);
    if (name)
        BeaconPrintf(CALLBACK_OUTPUT, "  %-16s 0x%08lx (%s)\n",
                     label, (unsigned long)hr, name);
    else
        BeaconPrintf(CALLBACK_OUTPUT, "  %-16s 0x%08lx\n",
                     label, (unsigned long)hr);
}

static void check_registry(const GUID *clsid)
{
    wchar_t wguid[64];
    char guid[64], base[160], subkey[200], server[512];

    guid[0] = 0;
    if (OLE32$StringFromGUID2(clsid, wguid, 64) > 0)
        bof_w2a(wguid, guid, sizeof(guid));
    BeaconPrintf(CALLBACK_OUTPUT, "  %-16s %s\n", "CLSID", guid);

    bof_snprintf(base, sizeof(base), "CLSID\\%s", guid);
    bof_snprintf(subkey, sizeof(subkey), "%s\\InprocServer32", base);
    if (bof_reg_str(HKEY_CLASSES_ROOT, subkey, NULL,
                    server, sizeof(server)) == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-16s %s\n", "InprocServer32", server);
    } else {
        bof_snprintf(subkey, sizeof(subkey), "%s\\LocalServer32", base);
        if (bof_reg_str(HKEY_CLASSES_ROOT, subkey, NULL,
                        server, sizeof(server)) == 0) {
            BeaconPrintf(CALLBACK_OUTPUT, "  %-16s %s\n",
                         "LocalServer32", server);
        } else {
            bof_snprintf(subkey, sizeof(subkey), "%s\\InprocHandler32", base);
            if (bof_reg_str(HKEY_CLASSES_ROOT, subkey, NULL,
                            server, sizeof(server)) == 0) {
                BeaconPrintf(CALLBACK_OUTPUT, "  %-16s %s\n",
                             "InprocHandler32", server);
            } else {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "  %-16s <not found in registry>\n", "Server");
            }
        }
    }

    {
        char appid[128], threading[128], treat[128];
        if (bof_reg_str(HKEY_CLASSES_ROOT, base, "AppID",
                        appid, sizeof(appid)) == 0)
            BeaconPrintf(CALLBACK_OUTPUT, "  %-16s %s\n", "AppID", appid);
        if (bof_reg_str(HKEY_CLASSES_ROOT, base, "TreatAs",
                        treat, sizeof(treat)) == 0)
            BeaconPrintf(CALLBACK_OUTPUT, "  %-16s %s\n", "TreatAs", treat);
        bof_snprintf(subkey, sizeof(subkey), "%s\\InprocServer32", base);
        if (bof_reg_str(HKEY_CLASSES_ROOT, subkey, "ThreadingModel",
                        threading, sizeof(threading)) == 0)
            BeaconPrintf(CALLBACK_OUTPUT, "  %-16s %s\n",
                         "ThreadingModel", threading);
    }
}

void go(char *args, int alen)
{
    datap parser;
    char *input = NULL;
    int ilen = 0, use_sta = 1;
    wchar_t winput[512];
    CLSID clsid;
    HRESULT hr, init_hr;
    int have_clsid = 0, did_init = 0;
    void *factory = NULL, *unknown = NULL, *dispatch = NULL;

    BeaconDataParse(&parser, args, alen);
    input = BeaconDataExtract(&parser, &ilen);
    if (!input || !input[0]) {
        BeaconPrintf(CALLBACK_ERROR,
                     "usage: com-probe <CLSID|ProgID>  "
                     "(e.g. {0002DF01-0000-0000-C000-000000000046} or WScript.Shell)\n");
        return;
    }

    bof_a2w(input, winput, 512);
    bof_memzero(&clsid, sizeof(clsid));

    hr = OLE32$CLSIDFromString(winput, &clsid);
    if (SUCCEEDED(hr)) {
        have_clsid = 1;
    } else {
        hr = OLE32$CLSIDFromProgID(winput, &clsid);
        if (SUCCEEDED(hr)) have_clsid = 1;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[*] COM probe: %s\n", input);
    if (!have_clsid) {
        print_hr("CLSID lookup", hr);
        BeaconPrintf(CALLBACK_ERROR,
                     "[!] Input is neither a parseable CLSID nor a registered ProgID.\n");
        return;
    }

    init_hr = OLE32$CoInitializeEx(NULL, use_sta ? COINIT_APARTMENTTHREADED
                                                 : COINIT_MULTITHREADED);
    if (SUCCEEDED(init_hr)) did_init = 1;
    else if (init_hr != RPC_E_CHANGED_MODE) {
        print_hr("CoInitializeEx", init_hr);
        return;
    }

    check_registry(&clsid);

    hr = OLE32$CoGetClassObject(&clsid, CLSCTX_ALL, NULL,
                                &bof_iid_iclassfactory, &factory);
    print_hr("ClassObject", hr);
    if (SUCCEEDED(hr) && factory) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-16s IClassFactory available\n", "Activation");
        obj_release(factory);
    }

    hr = OLE32$CoCreateInstance(&clsid, NULL, CLSCTX_ALL,
                                &bof_iid_iunknown, &unknown);
    print_hr("CoCreateInstance", hr);
    if (SUCCEEDED(hr) && unknown) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-16s %p\n", "IUnknown", unknown);
        if (SUCCEEDED(((fn_qi)(*(void ***)unknown)[0])(unknown,
                        &bof_iid_idispatch, &dispatch)) && dispatch) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-16s yes (%p)\n", "IDispatch", dispatch);
            obj_release(dispatch);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "  %-16s no\n", "IDispatch");
        }
        obj_release(unknown);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  %-16s class is not instantiable in this context\n",
                     "Result");
    }

    if (did_init) OLE32$CoUninitialize();
}
