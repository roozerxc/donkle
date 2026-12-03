/* SHA-1, HMAC-SHA1, base32 and HOTP/TOTP. Self-contained so it does not
   depend on any particular CryptoAPI provider being present on old systems. */
#include <string.h>
#include "totp.h"

typedef struct {
    unsigned int h[5];
    unsigned __int64 len;   /* total bytes */
    unsigned char buf[64];
    unsigned int n;         /* bytes in buf */
} Sha1;

#define ROL(x, c) (((x) << (c)) | ((x) >> (32 - (c))))

static void sha1_block(Sha1 *s, const unsigned char *p)
{
    unsigned int w[80], a, b, c, d, e, f, k, t;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = ((unsigned int)p[i * 4] << 24) | ((unsigned int)p[i * 4 + 1] << 16) |
               ((unsigned int)p[i * 4 + 2] << 8) | (unsigned int)p[i * 4 + 3];
    for (; i < 80; i++)
        w[i] = ROL(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3]; e = s->h[4];
    for (i = 0; i < 80; i++) {
        if (i < 20)      { f = (b & c) | (~b & d);           k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d;                    k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d);  k = 0x8F1BBCDC; }
        else             { f = b ^ c ^ d;                    k = 0xCA62C1D6; }
        t = ROL(a, 5) + f + e + k + w[i];
        e = d; d = c; c = ROL(b, 30); b = a; a = t;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e;
}

static void sha1_init(Sha1 *s)
{
    s->h[0] = 0x67452301; s->h[1] = 0xEFCDAB89; s->h[2] = 0x98BADCFE;
    s->h[3] = 0x10325476; s->h[4] = 0xC3D2E1F0;
    s->len = 0; s->n = 0;
}

static void sha1_update(Sha1 *s, const unsigned char *p, size_t len)
{
    s->len += len;
    while (len > 0) {
        size_t take = 64 - s->n;
        if (take > len) take = len;
        memcpy(s->buf + s->n, p, take);
        s->n += (unsigned int)take; p += take; len -= take;
        if (s->n == 64) { sha1_block(s, s->buf); s->n = 0; }
    }
}

static void sha1_final(Sha1 *s, unsigned char out[20])
{
    unsigned __int64 bits = s->len * 8;
    unsigned char pad = 0x80, zero = 0, lenbuf[8];
    int i;

    sha1_update(s, &pad, 1);
    while (s->n != 56) sha1_update(s, &zero, 1);
    for (i = 0; i < 8; i++) lenbuf[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha1_update(s, lenbuf, 8);
    for (i = 0; i < 20; i++) out[i] = (unsigned char)(s->h[i / 4] >> (24 - 8 * (i % 4)));
    memset(s, 0, sizeof(*s));
}

void hmac_sha1(const unsigned char *key, size_t keylen,
               const unsigned char *msg, size_t msglen, unsigned char out[20])
{
    unsigned char k[64], pad[64], inner[20];
    Sha1 s;
    int i;

    memset(k, 0, sizeof(k));
    if (keylen > 64) {
        sha1_init(&s); sha1_update(&s, key, keylen); sha1_final(&s, k);
    } else {
        memcpy(k, key, keylen);
    }

    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha1_init(&s); sha1_update(&s, pad, 64); sha1_update(&s, msg, msglen); sha1_final(&s, inner);

    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5C;
    sha1_init(&s); sha1_update(&s, pad, 64); sha1_update(&s, inner, 20); sha1_final(&s, out);

    memset(k, 0, sizeof(k)); memset(pad, 0, sizeof(pad)); memset(inner, 0, sizeof(inner));
}

void pbkdf2_hmac_sha1(const unsigned char *pw, size_t pwlen,
                      const unsigned char *salt, size_t saltlen,
                      unsigned int iterations, unsigned char out[20])
{
    /* Single output block (dkLen = 20). The HMAC pad states are hashed once
       and copied per iteration, so each iteration costs two SHA-1 blocks. */
    unsigned char k[64], pad[64], u[20], inner[20];
    static const unsigned char block1[4] = { 0, 0, 0, 1 };
    Sha1 ictx, octx, c;
    unsigned int j;
    int i;

    memset(k, 0, sizeof(k));
    if (pwlen > 64) { sha1_init(&c); sha1_update(&c, pw, pwlen); sha1_final(&c, k); }
    else memcpy(k, pw, pwlen);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha1_init(&ictx); sha1_update(&ictx, pad, 64);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5C;
    sha1_init(&octx); sha1_update(&octx, pad, 64);

    c = ictx; sha1_update(&c, salt, saltlen); sha1_update(&c, block1, 4); sha1_final(&c, inner);
    c = octx; sha1_update(&c, inner, 20); sha1_final(&c, u);
    memcpy(out, u, 20);
    for (j = 1; j < iterations; j++) {
        c = ictx; sha1_update(&c, u, 20); sha1_final(&c, inner);
        c = octx; sha1_update(&c, inner, 20); sha1_final(&c, u);
        for (i = 0; i < 20; i++) out[i] ^= u[i];
    }
    memset(k, 0, sizeof(k)); memset(pad, 0, sizeof(pad)); memset(u, 0, sizeof(u));
    memset(inner, 0, sizeof(inner)); memset(&ictx, 0, sizeof(ictx)); memset(&octx, 0, sizeof(octx));
}

unsigned int hotp(const unsigned char *key, size_t keylen, unsigned __int64 counter, int digits)
{
    unsigned char msg[8], h[20];
    unsigned int bin, mod = 1;
    int i, off;

    for (i = 7; i >= 0; i--) { msg[i] = (unsigned char)counter; counter >>= 8; }
    hmac_sha1(key, keylen, msg, 8, h);
    off = h[19] & 0x0F;
    bin = ((unsigned int)(h[off] & 0x7F) << 24) | ((unsigned int)h[off + 1] << 16) |
          ((unsigned int)h[off + 2] << 8) | (unsigned int)h[off + 3];
    memset(h, 0, sizeof(h));
    for (i = 0; i < digits; i++) mod *= 10;
    return bin % mod;
}

int base32_normalize(const wchar_t *in, char *out, int outmax)
{
    int n = 0;
    for (; *in; in++) {
        wchar_t c = *in;
        if (c == L' ' || c == L'-' || c == L'=' || c == L'\t' || c == L'\r' || c == L'\n')
            continue;
        if (c >= L'a' && c <= L'z') c = (wchar_t)(c - L'a' + L'A');
        if (!((c >= L'A' && c <= L'Z') || (c >= L'2' && c <= L'7')))
            return -1;
        if (n + 1 >= outmax) return -1;
        out[n++] = (char)c;
    }
    out[n] = 0;
    return n;
}

int base32_decode(const char *in, unsigned char *out, int outmax)
{
    unsigned int buf = 0;
    int bits = 0, n = 0, v;

    for (; *in; in++) {
        char c = *in;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= '2' && c <= '7') v = c - '2' + 26;
        else return -1;
        buf = (buf << 5) | (unsigned int)v;
        bits += 5;
        if (bits >= 8) {
            if (n >= outmax) return -1;
            out[n++] = (unsigned char)(buf >> (bits - 8));
            bits -= 8;
            buf &= (1u << bits) - 1;
        }
    }
    return n;
}
