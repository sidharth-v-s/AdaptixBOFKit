/*
 * bof-smbrelay-check [target]
 *
 * Check whether an SMB server enforces SMB signing, which decides if it can
 * be used as an SMB relay target.  Sends a bare SMB2 NEGOTIATE (dialects
 * 2.0.2 through 3.0.2) to TCP/445 and reads the SecurityMode flags in the
 * response:
 *
 *   bit 0 = signing enabled
 *   bit 1 = signing required  -> relay to this host will fail
 *
 * With no target, only the local LanmanServer setting is read.  With a
 * target, the remote check runs and a local fallback is printed if the
 * connection fails.
 *
 * No credentials are used; NEGOTIATE is pre-authentication.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

static void put16(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}

static void put32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

static unsigned long get32(const unsigned char *p)
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
           ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}

static unsigned get16(const unsigned char *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static int tcp_connect(DWORD addr, int port, int timeout_ms)
{
    SOCKET s;
    struct sockaddr_in sa;
    u_long nonblock = 1;
    int rc;

    s = WS2_32$socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return (int)INVALID_SOCKET;
    WS2_32$ioctlsocket(s, FIONBIO, &nonblock);

    bof_memzero(&sa, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = WS2_32$htons((unsigned short)port);
    sa.sin_addr.S_un.S_addr = addr;

    rc = WS2_32$connect(s, (const struct sockaddr *)&sa, sizeof(sa));
    if (rc == SOCKET_ERROR) {
        int err = WS2_32$WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
            fd_set wf;
            struct timeval tv;
            FD_ZERO(&wf);
            FD_SET(s, &wf);
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            rc = WS2_32$select(0, NULL, &wf, NULL, &tv);
            if (rc > 0 && wf.fd_count > 0) {
                int soerr = 0, solen = sizeof(soerr);
                if (WS2_32$getsockopt(s, SOL_SOCKET, SO_ERROR,
                                      (char *)&soerr, &solen) == 0 && soerr == 0)
                    rc = 0;
                else
                    rc = -1;
            } else {
                rc = -1;
            }
        } else {
            rc = -1;
        }
    }
    if (rc != 0) {
        WS2_32$closesocket(s);
        return (int)INVALID_SOCKET;
    }
    return (int)s;
}

static int recv_all(SOCKET s, unsigned char *buf, int len)
{
    int got = 0;
    while (got < len) {
        int n = WS2_32$recv(s, (char *)buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += n;
    }
    return got;
}

static int remote_check(const char *target)
{
    static const unsigned short dialects[] = {0x0202, 0x0210, 0x0300, 0x0302};
    unsigned char req[128], hdr[4], resp[65536];
    int n = 0, i, sock;
    unsigned long addr;
    unsigned long status, secmode;
    unsigned dialect;
    int body = 64 + 36 + (int)(sizeof(dialects) / sizeof(dialects[0])) * 2;

    addr = WS2_32$inet_addr(target);
    if (addr == INADDR_NONE) {
        struct hostent *he = WS2_32$gethostbyname(target);
        if (!he || !he->h_addr_list[0]) {
            BeaconPrintf(CALLBACK_ERROR, "cannot resolve %s\n", target);
            return -1;
        }
        bof_memcpy(&addr, he->h_addr_list[0], 4);
    }

    sock = tcp_connect(addr, 445, 4000);
    if (sock == (int)INVALID_SOCKET) {
        BeaconPrintf(CALLBACK_ERROR, "TCP/445 connect to %s failed (error %d)\n",
                     target, WS2_32$WSAGetLastError());
        return -1;
    }

    bof_memzero(req, sizeof(req));
    req[0] = 0x00;                       /* NetBIOS session message */
    req[1] = (unsigned char)((body >> 16) & 0xff);
    req[2] = (unsigned char)((body >> 8) & 0xff);
    req[3] = (unsigned char)(body & 0xff);

    /* SMB2 header */
    req[4] = 0xFE; req[5] = 'S'; req[6] = 'M'; req[7] = 'B';
    put16(req + 8, 64);                  /* StructureSize */
    put32(req + 12, 0);                  /* Status */
    put16(req + 16, 0);                  /* Command = NEGOTIATE */
    put16(req + 18, 1);                  /* CreditRequest */
    put32(req + 20, 0);                  /* Flags */
    put32(req + 24, 0);                  /* NextCommand */
    put32(req + 28, 0);                  /* MessageId low */
    put32(req + 32, 0);                  /* MessageId high */
    put32(req + 36, 0);                  /* ProcessId */
    put32(req + 40, 0);                  /* TreeId */
    put32(req + 44, 0);                  /* SessionId low */
    put32(req + 48, 0);                  /* SessionId high */
    /* Signature (52..67) stays zero. */

    /* NEGOTIATE request body begins at 68 */
    put16(req + 68, 36);                 /* StructureSize */
    put16(req + 70, (unsigned)(sizeof(dialects) / sizeof(dialects[0])));
    put16(req + 72, 1);                  /* SecurityMode = signing enabled */
    put16(req + 74, 0);                  /* Reserved */
    put32(req + 76, 0);                  /* Capabilities */
    for (i = 0; i < 16; i++) req[80 + i] = (unsigned char)(0x40 + i);
    put32(req + 96, 0);                  /* ClientStartTime low */
    put32(req + 100, 0);                 /* ClientStartTime high */
    for (i = 0; i < (int)(sizeof(dialects) / sizeof(dialects[0])); i++)
        put16(req + 104 + i * 2, dialects[i]);

    if (WS2_32$send((SOCKET)sock, (const char *)req, 4 + body, 0) != 4 + body) {
        BeaconPrintf(CALLBACK_ERROR, "send(NEGOTIATE) failed\n");
        WS2_32$closesocket((SOCKET)sock);
        return -1;
    }

    if (recv_all((SOCKET)sock, hdr, 4) != 4) {
        BeaconPrintf(CALLBACK_ERROR, "no NetBIOS reply\n");
        WS2_32$closesocket((SOCKET)sock);
        return -1;
    }
    n = ((int)hdr[1] << 16) | ((int)hdr[2] << 8) | (int)hdr[3];
    if (n < 8 || n > (int)sizeof(resp)) {
        BeaconPrintf(CALLBACK_ERROR, "invalid SMB2 reply length %d\n", n);
        WS2_32$closesocket((SOCKET)sock);
        return -1;
    }
    if (recv_all((SOCKET)sock, resp, n) != n) {
        BeaconPrintf(CALLBACK_ERROR, "short SMB2 reply\n");
        WS2_32$closesocket((SOCKET)sock);
        return -1;
    }
    WS2_32$closesocket((SOCKET)sock);

    if (n < 72 || resp[0] != 0xFE || resp[1] != 'S' ||
        resp[2] != 'M' || resp[3] != 'B') {
        BeaconPrintf(CALLBACK_ERROR, "not an SMB2 NEGOTIATE response\n");
        return -1;
    }

    status = get32(resp + 8);
    secmode = get16(resp + 66);
    dialect = get16(resp + 68);

    BeaconPrintf(CALLBACK_OUTPUT, "[*] target       : %s\n", target);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] status       : 0x%08lx%s\n",
                 status, status == 0 ? " (success)" : "");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] dialect      : 0x%04x\n", dialect);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] SecurityMode : 0x%04lx (signing %s, %s)\n",
                 secmode,
                 (secmode & 1) ? "enabled" : "disabled",
                 (secmode & 2) ? "REQUIRED" : "not required");

    if (secmode & 2) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[-] SMB signing is required: this host is not a usable "
                     "relay target\n");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[!] SMB signing is not required: this host can be an "
                     "SMB relay target\n");
    }
    return (secmode & 2) ? 1 : 0;
}

static void local_check(void)
{
    DWORD req = 0;
    char target[512] = "";

    BeaconPrintf(CALLBACK_OUTPUT, "\n[local LanmanServer]\n");
    if (bof_reg_dword(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
            "RequireSecuritySignature", &req) == 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "  RequireSecuritySignature = %lu (%s)\n",
                     (unsigned long)req, req ? "required" : "not required");
        if (bof_reg_str(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
                "EnableSecuritySignature", target, sizeof(target)) == 0) {
            /* value is usually a DWORD; the string read is only a sanity check */
        }
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  RequireSecuritySignature is not set "
                     "(default: not required)\n");
    }
}

void go(char *args, int alen)
{
    datap parser;
    char *target = NULL;
    int tlen = 0;
    WSADATA wsa;

    BeaconDataParse(&parser, args, alen);
    target = BeaconDataExtract(&parser, &tlen);
    if (!target || !target[0]) target = "";

    BeaconPrintf(CALLBACK_OUTPUT, "================ SMB signing / relay check ================\n");

    if (target[0]) {
        if (WS2_32$WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            BeaconPrintf(CALLBACK_ERROR, "WSAStartup failed\n");
            return;
        }
        if (remote_check(target) < 0) {
            BeaconPrintf(CALLBACK_OUTPUT,
                         "[*] remote check failed; falling back to local setting\n");
            local_check();
        }
        WS2_32$WSACleanup();
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] no target supplied; checking the local server only\n");
        local_check();
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[*] pass a host or IP to check a remote SMB server\n");
    }
}
