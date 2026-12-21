/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file crypto.c
 * @brief Cryptographic functions
 */

#include "crypto.h"

#include <crypto/blake2s.h>
#include <crypto/chacha.h>
#include <crypto/utils.h>
#include <linux/base64.h>
#include <linux/random.h>
#include <linux/string.h>
#include <linux/unaligned.h>

#include "compat.h"

int decode_key_b64_to_raw(const char *key_b64, u8 *key_raw)
{
    if (key_b64[TUNSTAR_KEY_BASE64_SIZE - 1] != '=')
        return -1;

    if (!memchr("AEIMQUYcgkosw048", key_b64[TUNSTAR_KEY_BASE64_SIZE - 2], 16))
        return -1;

    int size = COMPAT_BASE64_DECODE_STD(key_b64, TUNSTAR_KEY_BASE64_SIZE, key_raw);

    if (size != CURVE25519_KEY_SIZE)
        return -1;

    return 0;
}

int get_pub_key_from_priv_key(u8 *pub_key, const u8 *priv_key)
{
    if (!curve25519_generate_public(pub_key, priv_key))
        return -1;

    return 0;
}

int generate_eph_key_pair(u8 *priv_key, u8 *pub_key)
{
    get_random_bytes(priv_key, CURVE25519_KEY_SIZE);
    curve25519_clamp_secret(priv_key);

    if (!curve25519_generate_public(pub_key, priv_key))
    {
        memzero_explicit(priv_key, CURVE25519_KEY_SIZE);
        return -1;
    }

    return 0;
}

int compute_ecdh_secret(u8 *secret, const u8 *adapter_priv_key, const u8 *peer_pub_key)
{
    if (!curve25519(secret, adapter_priv_key, peer_pub_key))
        return -1;

    return 0;
}

void derive_kdf_key(u8 *kdf_key, u8 label, const u8 *es, const u8 *ss, const u8 *ee)
{
    COMPAT_BLAKE2S_CTX ctx;

    blake2s_init(&ctx, BLAKE2S_HASH_SIZE);
    blake2s_update(&ctx, &label, 1);

    if (es)
        blake2s_update(&ctx, es, CURVE25519_KEY_SIZE);

    if (ss)
        blake2s_update(&ctx, ss, CURVE25519_KEY_SIZE);

    if (ee)
        blake2s_update(&ctx, ee, CURVE25519_KEY_SIZE);

    blake2s_final(&ctx, kdf_key);
    memzero_explicit(&ctx, sizeof(ctx));
}

void crypt_hs_chacha20(u8 *data, unsigned int size, const u8 *key_enc)
{
    static const u8 zero_iv[CHACHA_IV_SIZE] = {0};
    struct chacha_state state;
    u32 key_words[CHACHA_KEY_WORDS];

    for (int i = 0; i < CHACHA_KEY_WORDS; ++i)
    {
        key_words[i] = get_unaligned_le32(key_enc + i * sizeof(u32));
    }

    COMPAT_CHACHA_INIT(&state, key_words, zero_iv);
    COMPAT_CHACHA20_CRYPT(&state, data, data, size);

    COMPAT_CHACHA_ZEROIZE_STATE(&state);
    memzero_explicit(key_words, sizeof(key_words));
}

void compute_hs_auth_tag(u8 *auth_tag, const u8 *data, size_t size, const u8 *key_auth)
{
    COMPAT_BLAKE2S(key_auth, BLAKE2S_HASH_SIZE, data, size, auth_tag, TUNSTAR_AUTH_TAG_SIZE);
}

int verify_hs_auth_tag(const u8 *auth_tag, const u8 *data, size_t size, const u8 *key_auth)
{
    u8 expected_tag[TUNSTAR_AUTH_TAG_SIZE];
    compute_hs_auth_tag(expected_tag, data, size, key_auth);

    if (crypto_memneq(auth_tag, expected_tag, TUNSTAR_AUTH_TAG_SIZE) != 0)
        return -1;

    return 0;
}

/**
 * @brief Encrypt or decrypt tunnel payload in place via ChaCha20 using nonce8
 * @note  Expands nonce8 to a 12-byte RFC 8439 nonce: [0x00000000 || le64(nonce8)]
 * @param [in, out] data Buffer to encrypt or decrypt in place (may be NULL if size == 0)
 * @param [in] size Number of bytes to process
 * @param [in] nonce8 64-bit nonce unique per key_enc
 * @param [in] key_enc Encryption key (32 bytes)
 */
static void crypt_tun_chacha20(u8 *data, unsigned int size, u64 nonce8, const u8 *key_enc)
{
    u64 iv[2] = {0, nonce8};
    struct chacha_state state;
    u32 key_words[CHACHA_KEY_WORDS];

    if (!size)
        return;

    for (int i = 0; i < CHACHA_KEY_WORDS; ++i)
    {
        key_words[i] = get_unaligned_le32(key_enc + i * sizeof(u32));
    }

    COMPAT_CHACHA_INIT(&state, key_words, (const u8 *)iv);
    COMPAT_CHACHA20_CRYPT(&state, data, data, size);

    COMPAT_CHACHA_ZEROIZE_STATE(&state);
    memzero_explicit(key_words, sizeof(key_words));
}

/**
 * @brief Compute 16-byte tunnel authentication tag over header prefix and payload via keyed BLAKE2s
 * @param [out] auth_tag Authentication tag (16 bytes)
 * @param [in] pkt_hdr_part Header prefix bytes preceding the tag to authenticate
 * @param [in] pkt_hdr_part_size Size of pkt_hdr_part in bytes
 * @param [in] payload Payload bytes to authenticate (may be NULL if payload_size == 0)
 * @param [in] payload_size Size of payload in bytes
 * @param [in] key_auth Authentication key (32 bytes)
 */
static void compute_tun_auth_tag(u8 *auth_tag,
                                 const u8 *pkt_hdr_part, size_t pkt_hdr_part_size,
                                 const u8 *payload, size_t payload_size,
                                 const u8 *key_auth)
{
    COMPAT_BLAKE2S_CTX ctx;

    __blake2s_init(&ctx, TUNSTAR_AUTH_TAG_SIZE, key_auth, BLAKE2S_HASH_SIZE);

    blake2s_update(&ctx, pkt_hdr_part, pkt_hdr_part_size);

    if (payload_size)
        blake2s_update(&ctx, payload, payload_size);

    blake2s_final(&ctx, auth_tag);
}

void encrypt_pkt_tun(u8 *auth_tag,
                     const u8 *pkt_hdr_part, size_t pkt_hdr_part_size,
                     u8 *payload, size_t payload_size,
                     u64 nonce8,
                     const u8 *key_auth,
                     const u8 *key_enc)
{
    crypt_tun_chacha20(payload, payload_size, nonce8, key_enc);

    compute_tun_auth_tag(auth_tag,
                         pkt_hdr_part, pkt_hdr_part_size,
                         payload, payload_size,
                         key_auth);
}

int decrypt_pkt_tun(const u8 *auth_tag,
                    const u8 *pkt_hdr_part, size_t pkt_hdr_part_size,
                    u8 *payload, size_t payload_size,
                    u64 nonce8,
                    const u8 *key_auth,
                    const u8 *key_enc)
{
    u8 expected_tag[TUNSTAR_AUTH_TAG_SIZE];

    compute_tun_auth_tag(expected_tag,
                         pkt_hdr_part, pkt_hdr_part_size,
                         payload, payload_size,
                         key_auth);

    if (crypto_memneq(expected_tag, auth_tag, TUNSTAR_AUTH_TAG_SIZE) != 0)
        return -1;

    crypt_tun_chacha20(payload, payload_size, nonce8, key_enc);

    return 0;
}

void memzero_32bytes_raw(u8 *buf)
{
    memzero_explicit(buf, CURVE25519_KEY_SIZE);
}
