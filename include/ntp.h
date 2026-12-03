#ifndef R3DACTED_NTP_H
#define R3DACTED_NTP_H

typedef struct {
    int ok;
    __int64 offset_ms;      /* add to local clock to get server time */
    __int64 delay_ms;       /* round-trip delay of the best sample */
    wchar_t server[256];    /* server that answered */
    wchar_t error[256];     /* last failure reason when !ok */
} NtpResult;

/* Current local system time in milliseconds since the Unix epoch. */
__int64 unix_now_ms(void);

/* Queries the servers in a comma/semicolon/space separated list in order
   (host, host:port, IPv4, or [IPv6]:port) and stops at the first one that
   answers. Blocking; call from a worker thread. WSAStartup must be done. */
void ntp_sync(const wchar_t *servers, NtpResult *r);

#endif
