/*
 * bof-bitlocker-status
 *
 * Query the local BitLocker WMI provider for every encryptable volume:
 * protection status, conversion status, encryption method, lock state and
 * key-protector presence.  This tells you whether a volume is really
 * encrypted, merely "encryption in progress", or suspended (which exposes
 * the clear-text volume key to anyone who can read the metadata).
 *
 * Namespace: ROOT\CIMV2\security\microsoftvolumeencryption
 * Read-only.  Local admin is normally required to see all properties.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#ifndef RPC_C_AUTHN_WINNT
#define RPC_C_AUTHN_WINNT 10
#endif
#ifndef RPC_C_AUTHZ_NONE
#define RPC_C_AUTHZ_NONE 0
#endif
#ifndef RPC_C_AUTHN_LEVEL_CALL
#define RPC_C_AUTHN_LEVEL_CALL 3
#endif
#ifndef RPC_C_IMP_LEVEL_IMPERSONATE
#define RPC_C_IMP_LEVEL_IMPERSONATE 3
#endif
#ifndef EOAC_NONE
#define EOAC_NONE 0
#endif

static const GUID bl_clsid_wbemlocator =
    {0x4590f811, 0x1d3a, 0x11d0, {0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}};
static const GUID bl_iid_iwbemlocator =
    {0xdc12a687, 0x737f, 0x11cf, {0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}};

static void bl_print_variant(const char *name, VARIANT *v)
{
    char tmp[1024];

    switch (v->vt) {
    case VT_EMPTY: BeaconPrintf(CALLBACK_OUTPUT, "  %-26s <empty>\n", name); break;
    case VT_NULL:  BeaconPrintf(CALLBACK_OUTPUT, "  %-26s <null>\n", name); break;
    case VT_BSTR:
        if (v->bstrVal) {
            bof_w2a(v->bstrVal, tmp, sizeof(tmp));
            BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %s\n", name, tmp);
        }
        break;
    case VT_I1:  BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %d\n", name, (int)v->cVal); break;
    case VT_UI1: BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %u\n", name, (unsigned)v->bVal); break;
    case VT_I2:  BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %d\n", name, (int)v->iVal); break;
    case VT_UI2: BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %u\n", name, (unsigned)v->uiVal); break;
    case VT_I4:  BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %ld\n", name, (long)v->lVal); break;
    case VT_UI4: BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %lu\n", name, (unsigned long)v->ulVal); break;
    case VT_I8:  BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %lld\n", name, (long long)v->llVal); break;
    case VT_UI8: BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %llu\n", name, (unsigned long long)v->ullVal); break;
    case VT_BOOL:
        BeaconPrintf(CALLBACK_OUTPUT, "  %-26s %s\n", name,
                     v->boolVal ? "TRUE" : "FALSE");
        break;
    default:
        BeaconPrintf(CALLBACK_OUTPUT, "  %-26s <vt=%u>\n", name, (unsigned)v->vt);
        break;
    }
}

static void bl_dump_props(IWbemClassObject *obj)
{
    SAFEARRAY *names = NULL;
    HRESULT hr;

    hr = obj->lpVtbl->GetNames(obj, NULL,
            WBEM_FLAG_ALWAYS | WBEM_FLAG_NONSYSTEM_ONLY, NULL, &names);
    if (FAILED(hr) || !names) {
        BeaconPrintf(CALLBACK_OUTPUT, "  <no properties>\n");
        return;
    }
    {
        LONG lo = 0, hi = -1, idx;
        OLEAUT32$SafeArrayGetLBound(names, 1, &lo);
        OLEAUT32$SafeArrayGetUBound(names, 1, &hi);
        for (idx = lo; idx <= hi; idx++) {
            BSTR nm = NULL;
            if (SUCCEEDED(OLEAUT32$SafeArrayGetElement(names, &idx, &nm)) && nm) {
                VARIANT val;
                OLEAUT32$VariantInit(&val);
                if (SUCCEEDED(obj->lpVtbl->Get(obj, nm, 0, &val, NULL, NULL))) {
                    char name[256];
                    bof_w2a(nm, name, sizeof(name));
                    bl_print_variant(name, &val);
                }
                OLEAUT32$VariantClear(&val);
                OLEAUT32$SysFreeString(nm);
            }
        }
    }
    OLEAUT32$SafeArrayDestroy(names);
}

void go(char *args, int alen)
{
    BSTR ns = NULL, lang = NULL, query = NULL;
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    IEnumWbemClassObject *en = NULL;
    HRESULT hr;
    int coinit = 0, objects = 0;

    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT, "================ BitLocker volume status ================\n");

    hr = OLE32$CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr)) coinit = 1;
    else if (hr != (HRESULT)0x80010106L) {
        BeaconPrintf(CALLBACK_ERROR, "CoInitializeEx failed: 0x%08lx\n",
                     (unsigned long)hr);
        return;
    }

    ns = OLEAUT32$SysAllocString(
        L"ROOT\\CIMV2\\security\\microsoftvolumeencryption");
    lang = OLEAUT32$SysAllocString(L"WQL");
    query = OLEAUT32$SysAllocString(
        L"SELECT * FROM Win32_EncryptableVolume");
    if (!ns || !lang || !query) {
        BeaconPrintf(CALLBACK_ERROR, "SysAllocString failed\n");
        goto cleanup;
    }

    hr = OLE32$CoCreateInstance(&bl_clsid_wbemlocator, NULL,
                                CLSCTX_INPROC_SERVER,
                                &bl_iid_iwbemlocator, (void **)&loc);
    if (FAILED(hr) || !loc) {
        BeaconPrintf(CALLBACK_ERROR, "CoCreateInstance(WbemLocator) failed: 0x%08lx\n",
                     (unsigned long)hr);
        goto cleanup;
    }

    hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL,
                                    NULL, &svc);
    if (FAILED(hr) || !svc) {
        BeaconPrintf(CALLBACK_ERROR,
                     "ConnectServer(BitLocker namespace) failed: 0x%08lx\n",
                     (unsigned long)hr);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  the BitLocker WMI provider is unavailable or access was denied\n");
        goto cleanup;
    }

    OLE32$CoSetProxyBlanket((IUnknown *)svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
                            NULL, RPC_C_AUTHN_LEVEL_CALL,
                            RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

    hr = svc->lpVtbl->ExecQuery(svc, lang, query,
                                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                                NULL, &en);
    if (FAILED(hr) || !en) {
        BeaconPrintf(CALLBACK_ERROR, "ExecQuery(Win32_EncryptableVolume) failed: 0x%08lx\n",
                     (unsigned long)hr);
        goto cleanup;
    }

    for (;;) {
        IWbemClassObject *obj = NULL;
        ULONG got = 0;
        hr = en->lpVtbl->Next(en, 5000, 1, &obj, &got);
        if (FAILED(hr) || !got || !obj) break;
        objects++;
        BeaconPrintf(CALLBACK_OUTPUT, "--- volume %d ---\n", objects);
        bl_dump_props(obj);
        obj->lpVtbl->Release(obj);
    }

    if (!objects)
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  no volumes returned (not BitLocker-capable or access denied)\n");
    else
        BeaconPrintf(CALLBACK_OUTPUT,
                     "\n[*] ProtectionStatus 1=on 0=off; ConversionStatus 1=fully "
                     "encrypted 0=clear 2/3=in progress\n");

cleanup:
    if (en)  en->lpVtbl->Release(en);
    if (svc) svc->lpVtbl->Release(svc);
    if (loc) loc->lpVtbl->Release(loc);
    if (query) OLEAUT32$SysFreeString(query);
    if (lang)  OLEAUT32$SysFreeString(lang);
    if (ns)    OLEAUT32$SysFreeString(ns);
    if (coinit) OLE32$CoUninitialize();
}
