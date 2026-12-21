/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file protocol.h
 * @brief Tunstar protocol packet types
 */

#ifndef TUNSTAR_PROTOCOL_H
#define TUNSTAR_PROTOCOL_H

#include <linux/types.h>

#include "crypto.h"

/**
 * @brief Top-level Tunstar packet types
 */
enum
{
    TUNSTAR_PKT_HS_REQ = 122, /**< Handshake request packet (122 - magic number to filter out commonly colliding traffic) */
    TUNSTAR_PKT_HS_REP,       /**< Handshake response packet */
    TUNSTAR_PKT_TUN,          /**< Tunnel packet (payload or keepalive) */
};

/**
 * @enum pkt_tun_type
 * @brief Internal classification of encapsulated tunnel packets
 */
enum pkt_tun_type
{
    TUNSTAR_PKT_PAYLOAD,   /**< Tunnel IP packet */
    TUNSTAR_PKT_KEEPALIVE, /**< Empty tunnel packet used for keepalive */
};

/**
 * @struct pkt_hs_req
 * @brief Handshake initiation request packet
 */
struct pkt_hs_req
{
    u32 pkt_type;                            /**< Packet type (TUNSTAR_PKT_HS_REQ) */
    u64 session_id_req;                      /**< Sender's session ID */
    u8 eph_pub_key[TUNSTAR_RAW_KEY_SIZE];    /**< Ephemeral public key (raw) */
    u8 st_pub_key_enc[TUNSTAR_RAW_KEY_SIZE]; /**< Encrypted static public key (raw) */
    u8 tai64n_enc[12];                       /**< Encrypted TAI64N timestamp (12 bytes, big-endian) */
    u8 auth_tag[TUNSTAR_AUTH_TAG_SIZE];      /**< Authentication tag */
} __packed;

/**
 * @struct pkt_hs_rep
 * @brief Handshake response packet
 */
struct pkt_hs_rep
{
    u32 pkt_type;                         /**< Packet type (TUNSTAR_PKT_HS_REP) */
    u64 session_id_rep;                   /**< Responder's session ID */
    u64 session_id_req;                   /**< Echoed session ID from the handshake request */
    u8 eph_pub_key[TUNSTAR_RAW_KEY_SIZE]; /**< Unencrypted ephemeral public key (raw) */
    u8 tai64n_enc[12];                    /**< Encrypted TAI64N timestamp (12 bytes, big-endian) */
    u8 auth_tag[TUNSTAR_AUTH_TAG_SIZE];   /**< Authentication tag */
} __packed;

/**
 * @struct pkt_tun_hdr
 * @brief Header for encapsulated tunnel data and keepalive packets
 */
struct pkt_tun_hdr
{
    u32 pkt_type;                       /**< Packet type (TUNSTAR_PKT_TUN) */
    u64 session_id;                     /**< Session ID (session_id_out for sender, session_id_in for receiver) */
    u64 nonce8;                         /**< Nonce (lower 8 bytes of 12-byte nonce; upper 4 bytes are unused, as always 0) */
    u8 auth_tag[TUNSTAR_AUTH_TAG_SIZE]; /**< Authentication tag */
} __packed;

#endif // TUNSTAR_PROTOCOL_H
