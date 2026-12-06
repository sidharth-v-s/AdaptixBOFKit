/*
 * wam-accounts - enumerate Web Account Manager (WAM) accounts for the
 * current user through the WinRT WebAuthenticationCoreManager.
 *
 * This lists work/school and Microsoft accounts that have been added to the
 * user profile.  It never requests or prints tokens; only provider and
 * account identifiers are reported.
 *
 * Technique: SpecterOps, "An Operator's Guide to Device-Joined Hosts and
 * the PRT Cookie" (2025) and Tw1sm/list-wam-accounts.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

/* ---- tiny WinRT ABI helpers --------------------------------------- */

typedef HRESULT (STDMETHODCALLTYPE *fn_qi)(void *, const IID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *fn_rel)(void *);
typedef HRESULT (STDMETHODCALLTYPE *fn_get_status)(void *, int *);
typedef HRESULT (STDMETHODCALLTYPE *fn_get_hstring)(void *, HSTRING *);
typedef HRESULT (STDMETHODCALLTYPE *fn_get_results)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *fn_put_handler)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *fn_find_provider)(void *, HSTRING, HSTRING, void **);
typedef HRESULT (STDMETHODCALLTYPE *fn_find_accounts)(void *, void *, HSTRING, void **);
typedef HRESULT (STDMETHODCALLTYPE *fn_get_accounts)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *fn_vector_size)(void *, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *fn_vector_at)(void *, UINT32, void **);

static void *vt_slot(void *obj, int index)
{
    return (*(void ***)obj)[index];
}

#define VFN(obj, idx, type) ((type)vt_slot((obj), (idx)))

static void obj_release(void *obj)
{
    if (obj) VFN(obj, 2, fn_rel)(obj);
}

static const IID bof_iid_async_info =
    {0x00000036, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const IID bof_iid_wam_statics =
    {0x6aca7c92, 0xa581, 0x4479, {0x9c, 0x10, 0x75, 0x2e, 0xff, 0x44, 0xfd, 0x34}};
static const IID bof_iid_wam_statics4 =
    {0x54e633fe, 0x96e0, 0x41e8, {0x98, 0x32, 0x12, 0x98, 0x89, 0x7c, 0x2a, 0xaf}};

/* Wait for an IAsyncOperation to leave the Started state. */
static void wait_async(void *op)
{
    void *info = NULL;
    int waited = 0, status = 0;

    if (!op) return;
    if (FAILED(VFN(op, 0, fn_qi)(op, &bof_iid_async_info, &info)) || !info) {
        KERNEL32$Sleep(750);
        return;
    }
    while (waited < 10000) {
        status = 0;
        if (FAILED(VFN(info, 7, fn_get_status)(info, &status))) break;
        if (status != 0) break; /* 1=Completed 2=Canceled 3=Error */
        KERNEL32$Sleep(50);
        waited += 50;
    }
    obj_release(info);
}

static HRESULT make_hstring(const wchar_t *s, HSTRING *out)
{
    if (!s || !out) return E_INVALIDARG;
    return COMBASE$WindowsCreateString(s, (UINT32)bof_wcslen(s), out);
}

static void print_hstring(const char *label, HSTRING h)
{
    UINT32 len = 0;
    LPCWSTR raw;
    char buf[512];

    if (!h) {
        BeaconPrintf(CALLBACK_OUTPUT, "    %-13s <null>\n", label);
        return;
    }
    raw = COMBASE$WindowsGetStringRawBuffer(h, &len);
    if (!raw) {
        BeaconPrintf(CALLBACK_OUTPUT, "    %-13s <unprintable>\n", label);
        return;
    }
    buf[0] = 0;
    bof_w2a(raw, buf, sizeof(buf));
    BeaconPrintf(CALLBACK_OUTPUT, "    %-13s %s\n", label, buf);
}

/*
 * Query one provider.  Returns the number of accounts printed, or -1 when
 * the provider operation itself failed.
 */
static int dump_provider(void *legacy, void *statics4,
                         const wchar_t *provider_id,
                         const wchar_t *authority)
{
    HSTRING hpid = NULL, hauth = NULL, hclient = NULL;
    void *provider_op = NULL, *provider = NULL, *accounts_op = NULL;
    void *accounts_result = NULL, *accounts = NULL, *account = NULL;
    HSTRING hprov_id = NULL, hprov_name = NULL;
    HRESULT hr;
    int count = -1;

    hr = make_hstring(provider_id, &hpid);
    if (FAILED(hr)) return -1;
    hr = make_hstring(authority, &hauth);
    if (FAILED(hr)) {
        COMBASE$WindowsDeleteString(hpid);
        return -1;
    }

    /* IWebAuthenticationCoreManagerStatics slot 12 */
    hr = VFN(legacy, 12, fn_find_provider)(legacy, hpid, hauth, &provider_op);
    COMBASE$WindowsDeleteString(hauth);
    COMBASE$WindowsDeleteString(hpid);
    if (FAILED(hr) || !provider_op) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  provider %ls: FindAccountProviderWithAuthorityAsync failed (0x%08lx)\n",
                     provider_id, (unsigned long)hr);
        return -1;
    }

    wait_async(provider_op);
    hr = VFN(provider_op, 13, fn_get_results)(provider_op, &provider);
    obj_release(provider_op);
    if (FAILED(hr) || !provider) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  provider %ls: provider lookup failed (0x%08lx)\n",
                     provider_id, (unsigned long)hr);
        return -1;
    }

    /* IWebAccountProvider slot 6/7 = Id/DisplayName */
    BeaconPrintf(CALLBACK_OUTPUT, "  provider %ls\n", provider_id);
    if (SUCCEEDED(VFN(provider, 6, fn_get_hstring)(provider, &hprov_id)))
        print_hstring("Provider Id:", hprov_id);
    if (SUCCEEDED(VFN(provider, 7, fn_get_hstring)(provider, &hprov_name)))
        print_hstring("Display Name:", hprov_name);

    hr = make_hstring(L"00000000-0000-0000-0000-000000000000", &hclient);
    if (FAILED(hr)) goto cleanup;

    /* IWebAuthenticationCoreManagerStatics4 slot 7 */
    hr = VFN(statics4, 7, fn_find_accounts)(statics4, provider, hclient,
                                            &accounts_op);
    COMBASE$WindowsDeleteString(hclient);
    hclient = NULL;
    if (FAILED(hr) || !accounts_op) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "    FindAllAccountsWithClientIdAsync failed (0x%08lx)\n",
                     (unsigned long)hr);
        goto cleanup;
    }

    wait_async(accounts_op);
    hr = VFN(accounts_op, 13, fn_get_results)(accounts_op, &accounts_result);
    obj_release(accounts_op);
    accounts_op = NULL;
    if (FAILED(hr) || !accounts_result) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "    account result failed (0x%08lx)\n", (unsigned long)hr);
        goto cleanup;
    }

    /* IFindAllAccountsResult slot 6 = Accounts */
    hr = VFN(accounts_result, 6, fn_get_accounts)(accounts_result, &accounts);
    if (FAILED(hr) || !accounts) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "    Accounts vector unavailable (0x%08lx)\n",
                     (unsigned long)hr);
        goto cleanup;
    }

    {
        UINT32 size = 0, i;
        if (FAILED(VFN(accounts, 7, fn_vector_size)(accounts, &size))) {
            BeaconPrintf(CALLBACK_OUTPUT, "    cannot read account count\n");
            goto cleanup;
        }
        count = (int)size;
        if (size == 0) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "    (no accounts for this provider)\n");
            goto cleanup;
        }
        for (i = 0; i < size; i++) {
            HSTRING user = NULL;
            account = NULL;
            if (FAILED(VFN(accounts, 6, fn_vector_at)(accounts, i, &account)) ||
                !account) {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "    account[%lu]: unavailable\n",
                             (unsigned long)i);
                continue;
            }
            if (SUCCEEDED(VFN(account, 7, fn_get_hstring)(account, &user))) {
                print_hstring("Account:", user);
                COMBASE$WindowsDeleteString(user);
            } else {
                BeaconPrintf(CALLBACK_OUTPUT,
                             "    Account:       <failed to read>\n");
            }
            obj_release(account);
            account = NULL;
        }
    }

cleanup:
    if (hclient) COMBASE$WindowsDeleteString(hclient);
    if (hprov_id) COMBASE$WindowsDeleteString(hprov_id);
    if (hprov_name) COMBASE$WindowsDeleteString(hprov_name);
    obj_release(accounts);
    obj_release(accounts_result);
    obj_release(accounts_op);
    obj_release(provider);
    return count;
}

void go(char *args, int alen)
{
    HSTRING class_name = NULL;
    void *statics4 = NULL, *legacy = NULL;
    HRESULT hr, init_hr;
    int total = 0, saw_provider = 0;

    (void)args; (void)alen;

    init_hr = COMBASE$RoInitialize(RO_INIT_MULTITHREADED);
    if (FAILED(init_hr) && init_hr != RPC_E_CHANGED_MODE) {
        BeaconPrintf(CALLBACK_ERROR,
                     "wam-accounts: RoInitialize failed (0x%08lx)\n",
                     (unsigned long)init_hr);
        return;
    }

    hr = make_hstring(
        L"Windows.Security.Authentication.Web.Core.WebAuthenticationCoreManager",
        &class_name);
    if (FAILED(hr)) {
        BeaconPrintf(CALLBACK_ERROR,
                     "wam-accounts: WindowsCreateString failed (0x%08lx)\n",
                     (unsigned long)hr);
        goto done;
    }

    hr = COMBASE$RoGetActivationFactory(class_name, &bof_iid_wam_statics4,
                                        &statics4);
    COMBASE$WindowsDeleteString(class_name);
    class_name = NULL;
    if (FAILED(hr) || !statics4) {
        BeaconPrintf(CALLBACK_ERROR,
                     "wam-accounts: RoGetActivationFactory failed (0x%08lx)\n",
                     (unsigned long)hr);
        goto done;
    }

    hr = VFN(statics4, 0, fn_qi)(statics4, &bof_iid_wam_statics, &legacy);
    if (FAILED(hr) || !legacy) {
        BeaconPrintf(CALLBACK_ERROR,
                     "wam-accounts: QI for IWebAuthenticationCoreManagerStatics "
                     "failed (0x%08lx)\n", (unsigned long)hr);
        goto done;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Web Account Manager accounts for the current user\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] No tokens or secrets are requested or displayed.\n\n");

    {
        int n;
        n = dump_provider(legacy, statics4, L"https://login.microsoft.com",
                          L"organizations");
        if (n >= 0) { saw_provider = 1; total += n; }

        n = dump_provider(legacy, statics4, L"https://login.live.com",
                          L"consumers");
        if (n >= 0) { saw_provider = 1; total += n; }
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n");
    if (!saw_provider) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[!] No WAM account provider was reachable. The host may "
                     "not be Azure AD/Entra joined, or the user profile has no "
                     "work/school accounts.\n");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "[*] Total WAM accounts: %d\n", total);
    }

done:
    if (class_name) COMBASE$WindowsDeleteString(class_name);
    obj_release(legacy);
    obj_release(statics4);
    if (SUCCEEDED(init_hr)) COMBASE$RoUninitialize();
}
