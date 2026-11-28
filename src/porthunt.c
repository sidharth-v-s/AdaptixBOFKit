/*
 * bof-porthunt <hostfile> <ports> [timeout_ms]
 *
 * Multi-target TCP connect sweep.  The file contains one IPv4 address or
 * hostname per line; blank lines and # comments are ignored.  Ports accepts
 * "80,443,22-25" just like bof-portscan.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

#define MAX_HOSTS 256

static int g_timeout_ms = 500;

static int try_port(DWORD addr, int port)
{
    SOCKET s;
    struct sockaddr_in sa;
    u_long nonblock = 1;
    int rc;

    s = WS2_32$socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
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
            tv.tv_sec = g_timeout_ms / 1000;
            tv.tv_usec = (g_timeout_ms % 1000) * 1000;
            rc = WS2_32$select(0, NULL, &wf, NULL, &tv);
            if (rc > 0 && wf.fd_count > 0 && wf.fd_array[0] == s) {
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

    WS2_32$closesocket(s);
    return rc == 0;
}

static int resolve_host(const char *name, DWORD *addr)
{
    struct hostent *he;
    *addr = WS2_32$inet_addr(name);
    if (*addr != INADDR_NONE) return 0;
    he = WS2_32$gethostbyname(name);
    if (!he || !he->h_addr_list || !he->h_addr_list[0]) return -1;
    bof_memcpy(addr, he->h_addr_list[0], 4);
    return 0;
}

static int scan_host(const char *name, const char *ports, int *total_open)
{
    DWORD addr;
    const char *p;
    char ip[32];
    int found = 0;

    if (resolve_host(name, &addr) != 0) {
        bof_error_text("resolve", name);
        return -1;
    }
    bof_ipv4(bof_ntohl(addr), ip);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %s (%s)\n", name, ip);

    p = ports;
    while (*p) {
        int start = 0, end = 0, port;
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        if (*p < '0' || *p > '9') { p++; continue; }
        while (*p >= '0' && *p <= '9') start = start * 10 + (*p++ - '0');
        end = start;
        if (*p == '-') {
            p++;
            end = 0;
            while (*p >= '0' && *p <= '9') end = end * 10 + (*p++ - '0');
        }
        if (end < start) { int t = start; start = end; end = t; }
        for (port = start; port <= end; port++) {
            if (port < 1 || port > 65535) continue;
            if (try_port(addr, port)) {
                BeaconPrintf(CALLBACK_OUTPUT, "    [open] %d/tcp\n", port);
                found++;
            }
        }
        while (*p && *p != ',') p++;
    }
    if (!found) BeaconPrintf(CALLBACK_OUTPUT, "    (no open ports)\n");
    *total_open += found;
    return 0;
}

void go(char *args, int alen)
{
    datap parser;
    char *file, *ports;
    int flen = 0, plen = 0;
    unsigned char *data = NULL;
    unsigned int size = 0;
    char *p, *end;
    int hosts = 0, open = 0;
    WSADATA wsa;

    BeaconDataParse(&parser, args, alen);
    file  = BeaconDataExtract(&parser, &flen);
    ports = BeaconDataExtract(&parser, &plen);
    g_timeout_ms = BeaconDataInt(&parser);
    if (g_timeout_ms < 50) g_timeout_ms = 50;
    if (g_timeout_ms > 10000) g_timeout_ms = 10000;
    if (!file || !file[0] || !ports || !ports[0]) {
        BeaconPrintf(CALLBACK_ERROR, "usage: porthunt <hostfile> <ports> [timeout_ms]\n");
        return;
    }
    if (bof_read_file(file, &data, &size) != 0) {
        bof_error_win32("read host file", KERNEL32$GetLastError(),
                        "check the path and read permission");
        bof_error_context("file", file);
        return;
    }

    if (WS2_32$WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        bof_error_win32("WSAStartup", WS2_32$WSAGetLastError(),
                        "Winsock is unavailable in this process");
        KERNEL32$VirtualFree(data, 0, MEM_RELEASE);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ Port hunt ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] file=%s ports=%s timeout=%dms\n",
                 file, ports, g_timeout_ms);

    end = (char *)data + size;
    p = (char *)data;
    while (p < end && hosts < MAX_HOSTS) {
        char line[512], *q = p;
        int n = 0;
        while (q < end && *q != '\n' && *q != '\r') {
            if (n < (int)sizeof(line) - 1) line[n++] = *q;
            q++;
        }
        line[n] = 0;
        p = q;
        while (p < end && (*p == '\n' || *p == '\r')) p++;
        bof_trim(line);
        if (!line[0] || line[0] == '#') continue;
        scan_host(line, ports, &open);
        hosts++;
    }
    if (hosts >= MAX_HOSTS)
        BeaconPrintf(CALLBACK_OUTPUT, "[!] host limit reached (%d)\n", MAX_HOSTS);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[*] %d host(s), %d open port(s)\n",
                 hosts, open);
    WS2_32$WSACleanup();
    KERNEL32$VirtualFree(data, 0, MEM_RELEASE);
}
