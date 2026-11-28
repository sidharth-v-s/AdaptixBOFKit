/*
 * bof-rpcmap <host> [port]
 *
 * Enumerate the endpoint mapper (epmapper) on a remote host through
 * RpcMgmtEpEltInqBegin / Next.  Prints interface UUID, version, the string
 * binding and the annotation for every registered endpoint.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define BOF_RPC_S_NO_MORE_ELEMENTS 1774

static void fmt_guid(const GUID *g, char *out, int outsz)
{
    char t[16];
    bof_strncpy(out, "{", outsz);
    bof_hex(g->Data1, 8, t);
    bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_strncat(out, "-", outsz - bof_strlen(out) - 1);
    bof_hex(g->Data2, 4, t);
    bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_strncat(out, "-", outsz - bof_strlen(out) - 1);
    bof_hex(g->Data3, 4, t);
    bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_strncat(out, "-", outsz - bof_strlen(out) - 1);
    bof_hex(g->Data4[0], 2, t); bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_hex(g->Data4[1], 2, t); bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_strncat(out, "-", outsz - bof_strlen(out) - 1);
    bof_hex(g->Data4[2], 2, t); bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_hex(g->Data4[3], 2, t); bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_hex(g->Data4[4], 2, t); bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_hex(g->Data4[5], 2, t); bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_hex(g->Data4[6], 2, t); bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_hex(g->Data4[7], 2, t); bof_strncat(out, t, outsz - bof_strlen(out) - 1);
    bof_strncat(out, "}", outsz - bof_strlen(out) - 1);
}

static int uuid_is_nil(const UUID *u)
{
    const unsigned char *p = (const unsigned char *)u;
    int i;
    for (i = 0; i < 16; i++) if (p[i]) return 0;
    return 1;
}

void go(char *args, int alen)
{
    datap parser;
    char *host, *portarg = "135";
    int hlen = 0, plen = 0;
    RPC_CSTR binding_str = NULL, ep_str = NULL;
    RPC_BINDING_HANDLE binding = NULL, elt = NULL;
    RPC_EP_INQ_HANDLE inq = NULL;
    RPC_STATUS st;
    int count = 0;

    BeaconDataParse(&parser, args, alen);
    host = BeaconDataExtract(&parser, &hlen);
    portarg = BeaconDataExtract(&parser, &plen);
    if (!host || !host[0]) {
        BeaconPrintf(CALLBACK_ERROR, "usage: rpcmap <host> [port]\n");
        return;
    }
    if (!portarg || !portarg[0]) portarg = "135";

    BeaconPrintf(CALLBACK_OUTPUT, "================ RPC endpoint map ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] host=%s port=%s\n", host, portarg);

    st = RPCRT4$RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncacn_ip_tcp",
                                         (RPC_CSTR)host, (RPC_CSTR)portarg,
                                         NULL, &binding_str);
    if (st != RPC_S_OK) {
        bof_error_rpc("RpcStringBindingCompose", st,
                      "cannot build the TCP binding string");
        return;
    }
    st = RPCRT4$RpcBindingFromStringBindingA(binding_str, &binding);
    RPCRT4$RpcStringFreeA(&binding_str);
    if (st != RPC_S_OK || !binding) {
        bof_error_rpc("RpcBindingFromStringBinding", st,
                      "cannot reach the endpoint mapper");
        return;
    }

    st = RPCRT4$RpcMgmtEpEltInqBegin(binding, RPC_C_EP_ALL_ELTS, NULL,
                                     RPC_C_VERS_ALL, NULL, &inq);
    if (st != RPC_S_OK || !inq) {
        bof_error_rpc("RpcMgmtEpEltInqBegin", st,
                      "epmapper refused the inquiry; check port 135 and firewall");
        RPCRT4$RpcBindingFree(&binding);
        return;
    }

    for (;;) {
        RPC_IF_ID ifid;
        UUID objuuid;
        RPC_CSTR annotation = NULL;
        char guid[64];

        bof_memzero(&ifid, sizeof(ifid));
        bof_memzero(&objuuid, sizeof(objuuid));
        st = RPCRT4$RpcMgmtEpEltInqNextA(inq, &ifid, &elt, &objuuid,
                                         &annotation);
        if (st == BOF_RPC_S_NO_MORE_ELEMENTS) break;
        if (st != RPC_S_OK) {
            bof_error_rpc("RpcMgmtEpEltInqNext", st,
                          "inquiry aborted before the endpoint list ended");
            break;
        }

        ep_str = NULL;
        if (elt) RPCRT4$RpcBindingToStringBindingA(elt, &ep_str);

        fmt_guid(&ifid.Uuid, guid, sizeof(guid));
        BeaconPrintf(CALLBACK_OUTPUT, "  %s v%u.%u\n", guid,
                     (unsigned)ifid.VersMajor, (unsigned)ifid.VersMinor);
        BeaconPrintf(CALLBACK_OUTPUT, "      endpoint : %s\n",
                     ep_str ? (char *)ep_str : "?");
        if (!uuid_is_nil(&objuuid)) {
            char og[64];
            fmt_guid(&objuuid, og, sizeof(og));
            BeaconPrintf(CALLBACK_OUTPUT, "      object   : %s\n", og);
        }
        if (annotation)
            BeaconPrintf(CALLBACK_OUTPUT, "      note     : %s\n",
                         (char *)annotation);

        if (ep_str) RPCRT4$RpcStringFreeA(&ep_str);
        if (annotation) RPCRT4$RpcStringFreeA(&annotation);
        if (elt) RPCRT4$RpcBindingFree(&elt);
        elt = NULL;

        count++;
        if (count >= 2000) {
            BeaconPrintf(CALLBACK_OUTPUT, "  ... truncated at 2000 entries\n");
            break;
        }
    }

    RPCRT4$RpcMgmtEpEltInqDone(&inq);
    RPCRT4$RpcBindingFree(&binding);
    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d endpoint(s)\n", count);
}
