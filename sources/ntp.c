/* Minimal SNTP (RFC 4330) client. Only measures the offset; it never changes
   the system clock, so no admin rights are needed. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "ntp.h"

#define NTP_UNIX_DELTA 2208988800ULL  /* seconds from 1900 to 1970 */
#define SAMPLES        3
#define TIMEOUT_MS     1000
#define GW_TIMEOUT_MS  400 /* a router on the LAN answers in a few ms or not at all */
#define MAX_TIMEOUTS   2   /* give up on an address after this many lost replies */
#define MAX_ADDRS      2   /* addresses tried per host name */
#define MAX_GATEWAYS   4

__int64 unix_now_ms(void)
{
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (__int64)((u.QuadPart - 116444736000000000ULL) / 10000ULL);
}

static unsigned int rd32(const unsigned char *p)
{
    return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) |
           ((unsigned int)p[2] << 8) | (unsigned int)p[3];
}

static void wr32(unsigned char *p, unsigned int v)
{
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
}

static __int64 ntp_to_ms(const unsigned char *p)
{
    unsigned __int64 s = rd32(p), f = rd32(p + 4);
    if (s < 0x80000000ULL) s += 0x100000000ULL;   /* NTP era 1 (after 2036) */
    return (__int64)(s - NTP_UNIX_DELTA) * 1000 + (__int64)((f * 1000) >> 32);
}

/* Returns 1 on success. *kod set when the server told us to go away. */
static int query_addr(const struct addrinfo *ai, DWORD timeout_ms, __int64 *offset,
                      __int64 *delay, int *kod, wchar_t *err, int errlen)
{
    SOCKET s;
    int i, got = 0, timeouts = 0;
    __int64 best_off = 0, best_del = 0;

    *kod = 0;
    s = socket(ai->ai_family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        _snwprintf(err, errlen, L"socket() failed (%d)", WSAGetLastError());
        err[errlen - 1] = 0;
        return 0;
    }

    for (i = 0; i < SAMPLES && !*kod; i++) {
        unsigned char pkt[48], resp[96];
        __int64 t1;
        unsigned __int64 sec;
        unsigned int frac;
        DWORD deadline;

        memset(pkt, 0, sizeof(pkt));
        pkt[0] = 0x23;  /* LI=0, VN=4, Mode=3 (client) */
        t1 = unix_now_ms();
        sec = (unsigned __int64)(t1 / 1000) + NTP_UNIX_DELTA;
        frac = (unsigned int)((((unsigned __int64)(t1 % 1000)) << 32) / 1000);
        /* low 16 fraction bits (~15 us) double as a nonce for matching replies */
        frac = (frac & 0xFFFF0000u) |
               ((GetTickCount() ^ GetCurrentProcessId() ^ (DWORD)(i * 40503u)) & 0xFFFFu);
        wr32(pkt + 40, (unsigned int)sec);
        wr32(pkt + 44, frac);

        if (sendto(s, (const char *)pkt, 48, 0, ai->ai_addr, (int)ai->ai_addrlen) != 48) {
            _snwprintf(err, errlen, L"sendto() failed (%d)", WSAGetLastError());
            err[errlen - 1] = 0;
            break;
        }

        deadline = GetTickCount() + timeout_ms;
        for (;;) {
            fd_set fs;
            struct timeval tv;
            DWORD now = GetTickCount(), left;
            int n;
            __int64 t2, t3, t4, off, del;
            int mode, li, stratum;

            if ((int)(deadline - now) <= 0) {
                lstrcpynW(err, L"no reply (timed out)", errlen);
                if (++timeouts >= MAX_TIMEOUTS) i = SAMPLES;
                break;
            }
            left = deadline - now;
            FD_ZERO(&fs);
            FD_SET(s, &fs);
            tv.tv_sec = (long)(left / 1000);
            tv.tv_usec = (long)((left % 1000) * 1000);
            if (select(0, &fs, NULL, NULL, &tv) <= 0) {
                lstrcpynW(err, L"no reply (timed out)", errlen);
                if (++timeouts >= MAX_TIMEOUTS) i = SAMPLES;  /* probably unreachable */
                break;
            }
            n = recvfrom(s, (char *)resp, sizeof(resp), 0, NULL, NULL);
            t4 = unix_now_ms();
            if (n == SOCKET_ERROR) {
                if (WSAGetLastError() == WSAECONNRESET) {
                    lstrcpynW(err, L"port unreachable", errlen);
                    break;
                }
                continue;
            }
            if (n < 48 || memcmp(resp + 24, pkt + 40, 8) != 0)
                continue;  /* stale or forged reply */

            li = resp[0] >> 6;
            mode = resp[0] & 7;
            stratum = resp[1];
            if (stratum == 0) {
                *kod = 1;
                _snwprintf(err, errlen, L"server refused (kiss code %.4hs)", (const char *)resp + 12);
                err[errlen - 1] = 0;
                break;
            }
            if (mode != 4 || li == 3 || stratum > 15) {
                lstrcpynW(err, L"server is not synchronized", errlen);
                break;
            }

            t2 = ntp_to_ms(resp + 32);
            t3 = ntp_to_ms(resp + 40);
            off = ((t2 - t1) + (t3 - t4)) / 2;
            del = (t4 - t1) - (t3 - t2);
            if (del < 0) del = 0;
            if (!got || del < best_del) { best_del = del; best_off = off; }
            got = 1;
            break;
        }
    }

    closesocket(s);
    if (got) { *offset = best_off; *delay = best_del; }
    return got;
}

/* label is what gets reported as the server name (defaults to spec). */
static int query_server(const wchar_t *spec, const wchar_t *label, DWORD timeout_ms, NtpResult *r)
{
    wchar_t host[256], port[16];
    char ahost[512], aport[32];
    const wchar_t *colon;
    struct addrinfo hints, *res = NULL, *ai;
    int rc, kod = 0, tried;

    if (!label) label = spec;
    lstrcpyW(port, L"123");
    if (spec[0] == L'[') {                     /* [v6addr]:port */
        const wchar_t *close = wcschr(spec, L']');
        size_t len;
        if (!close) { lstrcpynW(r->error, L"bad IPv6 address", 256); return 0; }
        len = (size_t)(close - spec - 1);
        if (len >= 256) len = 255;
        wcsncpy(host, spec + 1, len); host[len] = 0;
        if (close[1] == L':') lstrcpynW(port, close + 2, 16);
    } else if ((colon = wcschr(spec, L':')) != NULL && wcschr(colon + 1, L':') == NULL) {
        size_t len = (size_t)(colon - spec);  /* host:port */
        if (len >= 256) len = 255;
        wcsncpy(host, spec, len); host[len] = 0;
        lstrcpynW(port, colon + 1, 16);
    } else {
        lstrcpynW(host, spec, 256);             /* host, IPv4 or bare IPv6 */
    }

    WideCharToMultiByte(CP_ACP, 0, host, -1, ahost, sizeof(ahost), NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, port, -1, aport, sizeof(aport), NULL, NULL);

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    rc = getaddrinfo(ahost, aport, &hints, &res);
    if (rc != 0 || !res) {
        _snwprintf(r->error, 256, L"%s: could not resolve host (%d)", label, rc);
        r->error[255] = 0;
        return 0;
    }

    for (ai = res, tried = 0; ai && !kod && tried < MAX_ADDRS; ai = ai->ai_next) {
        wchar_t err[160] = L"unknown error";
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
        tried++;
        if (query_addr(ai, timeout_ms, &r->offset_ms, &r->delay_ms, &kod, err, 160)) {
            freeaddrinfo(res);
            r->ok = 1;
            lstrcpynW(r->server, label, 256);
            return 1;
        }
        _snwprintf(r->error, 256, L"%s: %s", label, err);
        r->error[255] = 0;
    }
    freeaddrinfo(res);
    return 0;
}

/* The "gateway" entry: try each IPv4 default gateway of the active adapters.
   Many home routers run an NTP server. GetAdaptersInfo works on XP. */
static int query_gateways(NtpResult *r)
{
    ULONG size = 0;
    IP_ADAPTER_INFO *info, *a;
    char seen[MAX_GATEWAYS][16];
    int nseen = 0, i;

    if (GetAdaptersInfo(NULL, &size) != ERROR_BUFFER_OVERFLOW || size == 0) {
        lstrcpynW(r->error, L"gateway: no network adapters found", 256);
        return 0;
    }
    info = (IP_ADAPTER_INFO *)malloc(size);
    if (!info || GetAdaptersInfo(info, &size) != NO_ERROR) {
        free(info);
        lstrcpynW(r->error, L"gateway: could not read adapter list", 256);
        return 0;
    }

    lstrcpynW(r->error, L"gateway: no default gateway found", 256);
    for (a = info; a && nseen < MAX_GATEWAYS; a = a->Next) {
        IP_ADDR_STRING *g;
        for (g = &a->GatewayList; g && nseen < MAX_GATEWAYS; g = g->Next) {
            const char *ip = g->IpAddress.String;
            wchar_t wip[16], label[48];
            int dup = 0;

            if (!ip[0] || strcmp(ip, "0.0.0.0") == 0) continue;
            for (i = 0; i < nseen; i++)
                if (strcmp(seen[i], ip) == 0) dup = 1;
            if (dup) continue;
            lstrcpynA(seen[nseen++], ip, 16);

            MultiByteToWideChar(CP_ACP, 0, ip, -1, wip, 16);
            _snwprintf(label, 48, L"gateway %s", wip);
            label[47] = 0;
            if (query_server(wip, label, GW_TIMEOUT_MS, r)) {
                free(info);
                return 1;
            }
        }
    }
    free(info);
    return 0;
}

void ntp_sync(const wchar_t *servers, NtpResult *r)
{
    const wchar_t *p = servers;

    memset(r, 0, sizeof(*r));
    lstrcpyW(r->error, L"no NTP servers configured");
    /* r->error is only meaningful when r->ok is 0 */

    while (*p) {
        wchar_t spec[256];
        int n = 0;
        while (*p == L',' || *p == L';' || *p == L' ' || *p == L'\t') p++;
        while (*p && *p != L',' && *p != L';' && *p != L' ' && *p != L'\t') {
            if (n < 255) spec[n++] = *p;
            p++;
        }
        spec[n] = 0;
        if (n == 0) continue;
        if (_wcsicmp(spec, L"gateway") == 0) {
            if (query_gateways(r)) return;
        } else if (query_server(spec, NULL, TIMEOUT_MS, r)) {
            return;
        }
    }
}
