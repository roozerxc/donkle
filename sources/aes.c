/* Small byte-oriented AES-256 (encryption only, which is all CTR needs).
   Self-contained so password protection works on XP without relying on
   which CryptoAPI AES provider is installed. Speed is irrelevant here:
   the accounts file is a few kilobytes at most. */
#include <string.h>
#include "aes.h"

static unsigned char g_sbox[256];
static int g_sbox_ready;

#define ROTL8(x, s) ((unsigned char)(((x) << (s)) | ((x) >> (8 - (s)))))

static unsigned char xtime(unsigned char x)
{
    return (unsigned char)((x << 1) ^ ((x & 0x80) ? 0x1B : 0x00));
}

/* Builds the S-box from GF(2^8) inverses (avoids a hand-typed table). */
static void sbox_init(void)
{
    unsigned char p = 1, q = 1;
    if (g_sbox_ready) return;
    do {
        unsigned char x;
        p = (unsigned char)(p ^ (p << 1) ^ ((p & 0x80) ? 0x1B : 0));   /* p *= 3 */
        q ^= (unsigned char)(q << 1);                                 /* q /= 3 */
        q ^= (unsigned char)(q << 2);
        q ^= (unsigned char)(q << 4);
        if (q & 0x80) q ^= 0x09;
        x = (unsigned char)(q ^ ROTL8(q, 1) ^ ROTL8(q, 2) ^ ROTL8(q, 3) ^ ROTL8(q, 4));
        g_sbox[p] = (unsigned char)(x ^ 0x63);
    } while (p != 1);
    g_sbox[0] = 0x63;
    g_sbox_ready = 1;
}

static void expand_key(const unsigned char key[32], unsigned char rk[240])
{
    unsigned char t[4], rcon = 1, u;
    int i, k;

    memcpy(rk, key, 32);
    for (i = 8; i < 60; i++) {
        memcpy(t, rk + (i - 1) * 4, 4);
        if (i % 8 == 0) {
            u = t[0];
            t[0] = (unsigned char)(g_sbox[t[1]] ^ rcon);
            t[1] = g_sbox[t[2]];
            t[2] = g_sbox[t[3]];
            t[3] = g_sbox[u];
            rcon = xtime(rcon);
        } else if (i % 8 == 4) {
            for (k = 0; k < 4; k++) t[k] = g_sbox[t[k]];
        }
        for (k = 0; k < 4; k++) rk[i * 4 + k] = (unsigned char)(rk[(i - 8) * 4 + k] ^ t[k]);
    }
}

static void encrypt_rk(const unsigned char rk[240], const unsigned char in[16], unsigned char out[16])
{
    unsigned char s[16], t[16];
    int r, c, i;

    for (i = 0; i < 16; i++) s[i] = (unsigned char)(in[i] ^ rk[i]);
    for (r = 1; r <= 14; r++) {
        /* SubBytes + ShiftRows (state is column-major: s[col*4 + row]) */
        for (c = 0; c < 4; c++)
            for (i = 0; i < 4; i++)
                t[c * 4 + i] = g_sbox[s[((c + i) % 4) * 4 + i]];
        if (r != 14) {   /* MixColumns */
            for (c = 0; c < 4; c++) {
                unsigned char a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
                unsigned char all = (unsigned char)(a0 ^ a1 ^ a2 ^ a3);
                t[c * 4]     ^= (unsigned char)(all ^ xtime((unsigned char)(a0 ^ a1)));
                t[c * 4 + 1] ^= (unsigned char)(all ^ xtime((unsigned char)(a1 ^ a2)));
                t[c * 4 + 2] ^= (unsigned char)(all ^ xtime((unsigned char)(a2 ^ a3)));
                t[c * 4 + 3] ^= (unsigned char)(all ^ xtime((unsigned char)(a3 ^ a0)));
            }
        }
        for (i = 0; i < 16; i++) s[i] = (unsigned char)(t[i] ^ rk[r * 16 + i]);
    }
    memcpy(out, s, 16);
    memset(s, 0, sizeof(s));
    memset(t, 0, sizeof(t));
}

void aes256_encrypt_block(const unsigned char key[32], const unsigned char in[16], unsigned char out[16])
{
    unsigned char rk[240];
    sbox_init();
    expand_key(key, rk);
    encrypt_rk(rk, in, out);
    memset(rk, 0, sizeof(rk));
}

void aes256_ctr(const unsigned char key[32], const unsigned char iv[16], unsigned char *buf, size_t len)
{
    unsigned char rk[240], ctr[16], ks[16];
    size_t off = 0, i;
    int k;

    sbox_init();
    expand_key(key, rk);
    memcpy(ctr, iv, 16);
    while (off < len) {
        encrypt_rk(rk, ctr, ks);
        for (i = 0; i < 16 && off < len; i++, off++) buf[off] ^= ks[i];
        for (k = 15; k >= 0; k--) if (++ctr[k] != 0) break;
    }
    memset(rk, 0, sizeof(rk));
    memset(ks, 0, sizeof(ks));
}
