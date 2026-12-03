#ifndef R3DACTED_TOTP_H
#define R3DACTED_TOTP_H

#include <stddef.h>

/* Uppercases a user-typed base32 secret and strips spaces, dashes, tabs and
   '=' padding. Returns the output length, or -1 on an invalid character or
   if the result does not fit in outmax (including terminator). */
int base32_normalize(const wchar_t *in, char *out, int outmax);

/* Decodes a normalized base32 string. Returns byte count or -1. */
int base32_decode(const char *in, unsigned char *out, int outmax);

void hmac_sha1(const unsigned char *key, size_t keylen,
               const unsigned char *msg, size_t msglen,
               unsigned char out[20]);

/* PBKDF2-HMAC-SHA1 (RFC 8018), one 20-byte output block. */
void pbkdf2_hmac_sha1(const unsigned char *pw, size_t pwlen,
                      const unsigned char *salt, size_t saltlen,
                      unsigned int iterations, unsigned char out[20]);

/* RFC 4226 HOTP value for the given counter (RFC 6238 TOTP when the counter
   is unix_time / period). digits: 6..8 */
unsigned int hotp(const unsigned char *key, size_t keylen,
                  unsigned __int64 counter, int digits);

#endif
