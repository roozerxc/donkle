#ifndef R3DACTED_AES_H
#define R3DACTED_AES_H

#include <stddef.h>

/* Encrypts one 16-byte block with AES-256. */
void aes256_encrypt_block(const unsigned char key[32], const unsigned char in[16], unsigned char out[16]);

/* AES-256 in CTR mode (encrypt and decrypt are the same). The 16-byte
   counter block starts at iv and is incremented big-endian per block. */
void aes256_ctr(const unsigned char key[32], const unsigned char iv[16], unsigned char *buf, size_t len);

#endif
