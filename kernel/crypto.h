/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file crypto.h
 * @brief Cryptographic functions for Tunstar
 */

#ifndef TUNSTAR_CRYPTO_H
#define TUNSTAR_CRYPTO_H

#include <crypto/curve25519.h>
#include <linux/types.h>

/** Base64-encoded X25519 key length in bytes (with trailing '=') */
#define TUNSTAR_KEY_BASE64_SIZE 44

/** Raw key length in bytes */
#define TUNSTAR_RAW_KEY_SIZE CURVE25519_KEY_SIZE

/** Raw secret length in bytes */
#define TUNSTAR_RAW_SECRET_SIZE CURVE25519_KEY_SIZE

/** Authentication tag length in bytes */
#define TUNSTAR_AUTH_TAG_SIZE 16

/**
 * @brief Domain separation labels for derive_kdf_key()
 */
enum
{
    TUNSTAR_KEY_HS_REQ_AUTH = 1,        /**< Handshake request authentication tag key (es, ss, NULL) */
    TUNSTAR_KEY_HS_REQ_ENC = 2,         /**< Handshake request encryption key (es, NULL, NULL) */
    TUNSTAR_KEY_HS_REP_AUTH = 3,        /**< Handshake reply authentication tag key (es, ss, ee) */
    TUNSTAR_KEY_HS_REP_ENC = 4,         /**< Handshake reply encryption key (es, ss, ee) */
    TUNSTAR_KEY_TUN_INITIATOR_AUTH = 5, /**< Tunnel authentication tag key for initiator->responder direction (es, ss, ee) */
    TUNSTAR_KEY_TUN_INITIATOR_ENC = 6,  /**< Tunnel encryption key for initiator->responder direction (es, ss, ee) */
    TUNSTAR_KEY_TUN_RESPONDER_AUTH = 7, /**< Tunnel authentication tag key for responder->initiator direction (es, ss, ee) */
    TUNSTAR_KEY_TUN_RESPONDER_ENC = 8,  /**< Tunnel encryption key for responder->initiator direction (es, ss, ee) */
};

/**
 * @brief Decode a standard Base64-encoded X25519 key into raw bytes
 * @param [in] key_b64 Base64-encoded key (44 bytes)
 * @param [out] key_raw Raw key (32 bytes)
 * @return 0 - on success, -1 - otherwise
 */
int decode_key_b64_to_raw(const char *key_b64, u8 *key_raw);

/**
 * @brief Derive X25519 public key from a raw private key
 * @param [out] pub_key Public key (32 bytes)
 * @param [in] priv_key Private key (32 bytes)
 * @return 0 - on success, -1 - otherwise
 */
int get_pub_key_from_priv_key(u8 *pub_key, const u8 *priv_key);

/**
 * @brief Generate ephemeral X25519 key pair
 * @param [out] priv_key Private key (32 bytes)
 * @param [out] pub_key Public key (32 bytes)
 * @return 0 - on success, -1 - otherwise
 */
int generate_eph_key_pair(u8 *priv_key, u8 *pub_key);

/**
 * @brief Compute X25519 ECDH shared secret
 * @note  For es (ephemeral-static), ss (static-static), and ee (ephemeral-ephemeral),
 *        always pass the local adapter private key and the remote peer public key,
 *        for example: compute_ecdh_secret(ss, adapter_st_priv_key, peer_st_pub_key)
 * @param [out] secret Shared secret (32 bytes)
 * @param [in] adapter_priv_key Local (adapter) private key (32 bytes)
 * @param [in] peer_pub_key Remote (peer) public key (32 bytes)
 * @return 0 - on success, -1 - otherwise
 */
int compute_ecdh_secret(u8 *secret, const u8 *adapter_priv_key, const u8 *peer_pub_key);

/**
 * @brief Derive a 32-byte symmetric key via BLAKE2s from domain label and ECDH secrets
 * @param [out] kdf_key Output buffer for the derived key (32 bytes)
 * @param [in] label Domain separation label identifying the handshake or transport key
 * @param [in] es Optional ephemeral-static shared secret (32 bytes, or NULL)
 * @param [in] ss Optional static-static shared secret (32 bytes, or NULL)
 * @param [in] ee Optional ephemeral-ephemeral shared secret (32 bytes, or NULL)
 */
void derive_kdf_key(u8 *kdf_key, u8 label, const u8 *es, const u8 *ss, const u8 *ee);

/**
 * @brief Encrypt or decrypt handshake payload in place via ChaCha20 with a zero nonce
 * @param [in, out] data Buffer to encrypt or decrypt in place
 * @param [in] size Number of bytes to process
 * @param [in] key_enc Encryption key (32 bytes)
 */
void crypt_hs_chacha20(u8 *data, unsigned int size, const u8 *key_enc);

/**
 * @brief Compute 16-byte handshake authentication tag via keyed BLAKE2s
 * @param [out] auth_tag Authentication tag (16 bytes)
 * @param [in] data Packet to authenticate
 * @param [in] size Size of input data in bytes
 * @param [in] key_auth Authentication key (32 bytes)
 */
void compute_hs_auth_tag(u8 *auth_tag, const u8 *data, size_t size, const u8 *key_auth);

/**
 * @brief Verify 16-byte handshake authentication tag in constant time
 * @param [in] auth_tag Authentication tag (16 bytes)
 * @param [in] data Packet bytes to authenticate
 * @param [in] size Size of input data in bytes
 * @param [in] key_auth Authentication key (32 bytes)
 * @return 0 - if tag is valid, -1 - otherwise
 */
int verify_hs_auth_tag(const u8 *auth_tag, const u8 *data, size_t size, const u8 *key_auth);

/**
 * @brief Encrypt tunnel payload in place via ChaCha20 and compute 16-byte BLAKE2s tag
 * @note  Expands nonce8 to a 12-byte RFC 8439 nonce: [0x00000000 || le64(nonce8)].
 *        Uses Encrypt-then-MAC with streaming BLAKE2s instead of chacha20poly1305_*()
 *        because auth_tag sits inside the header before payload; this authenticates
 *        both parts without copying, zeroing the tag, or requiring skb tailroom.
 * @param [out] auth_tag Authentication tag (16 bytes)
 * @param [in] pkt_hdr_part Header prefix bytes preceding the tag to authenticate
 * @param [in] pkt_hdr_part_size Size of pkt_hdr_part in bytes
 * @param [in, out] payload Payload buffer to encrypt in place (may be NULL if payload_size == 0)
 * @param [in] payload_size Payload size in bytes
 * @param [in] nonce8 64-bit nonce unique per key_enc
 * @param [in] key_auth Authentication key (32 bytes)
 * @param [in] key_enc Encryption key (32 bytes)
 */
void encrypt_pkt_tun(u8 *auth_tag,
                     const u8 *pkt_hdr_part, size_t pkt_hdr_part_size,
                     u8 *payload, size_t payload_size,
                     u64 nonce8,
                     const u8 *key_enc,
                     const u8 *key_auth);

/**
 * @brief Verify 16-byte BLAKE2s tag in constant time and decrypt tunnel payload in place via ChaCha20
 * @note  Expands nonce8 to a 12-byte RFC 8439 nonce: [0x00000000 || le64(nonce8)].
 *        Uses Encrypt-then-MAC with streaming BLAKE2s instead of chacha20poly1305_*()
 *        because auth_tag sits inside the header before payload; this verifies both
 *        parts before decryption without copying, zeroing the tag, or requiring skb tailroom.
 * @param [in] auth_tag Authentication tag (16 bytes)
 * @param [in] pkt_hdr_part Header prefix bytes preceding the tag to authenticate
 * @param [in] pkt_hdr_part_size Size of pkt_hdr_part in bytes
 * @param [in, out] payload Payload buffer to decrypt in place (may be NULL if payload_size == 0)
 * @param [in] payload_size Payload size in bytes
 * @param [in] nonce8 64-bit nonce unique per key_enc
 * @param [in] key_auth Authentication key (32 bytes)
 * @param [in] key_enc Encryption key (32 bytes)
 * @return 0 - on success, -1 - otherwise
 */
int decrypt_pkt_tun(const u8 *auth_tag,
                    const u8 *pkt_hdr_part, size_t pkt_hdr_part_size,
                    u8 *payload, size_t payload_size,
                    u64 nonce8,
                    const u8 *key_auth,
                    const u8 *key_enc);

/**
 * @brief Securely zeroize a raw 32-byte key or secret buffer
 * @param [out] buf Buffer to clear (32 bytes)
 */
void memzero_32bytes_raw(u8 *buf);

#endif // TUNSTAR_CRYPTO_H
