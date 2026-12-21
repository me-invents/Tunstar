/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file session.h
 * @brief Tunstar cryptographic peer session management interface
 */

#ifndef TUNSTAR_SESSION_H
#define TUNSTAR_SESSION_H

#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/kref.h>
#include <linux/rcupdate.h>
#include <linux/seqlock.h>
#include <linux/types.h>

#include "crypto.h"

/** Tunstar session duration (ms) */
#define TUNSTAR_SESSION_DURATION 120000

/** Size of the sliding replay-protection window in packets (a power of 2) */
#define TUNSTAR_NONCE_WINDOW_SIZE 2048

struct peer;
struct peer_table;

/**
 * @struct nonce_filter
 * @brief Sliding bitmap window for anti-replay protection against duplicate or stale nonces
 */
struct nonce_filter
{
    u64 in_nonce8_max; /**< Highest authenticated incoming nonce counter (lower 8 bytes) */

    /** Bitmask of received nonces relative to in_nonce8_max (bit 0 = in_nonce8_max) */
    DECLARE_BITMAP(bitmap, TUNSTAR_NONCE_WINDOW_SIZE);

    seqcount_t bitmap_seq; /**< Seqcount synchronizing lockless RX prechecks with serialized padata updates */
};

/**
 * @struct session
 * @brief Active cryptographic session state for a VPN peer
 */
struct session
{
    u64 session_in_id;                        /**< Unique incoming session ID (assigned locally) */
    u64 session_out_id;                       /**< Unique outgoing session ID (assigned by remote peer) */

    atomic_t is_ready;                        /**< Flag: 1 if handshake is complete and keys are populated */
    bool is_initiator;                        /**< Flag: true if the session was initiated locally */
    bool is_confirmed;                        /**< Flag: true if the session may be rotated */

    u8 eph_priv_key[TUNSTAR_RAW_KEY_SIZE];    /**< Raw 32-byte static private key */
    u8 eph_pub_key[TUNSTAR_RAW_KEY_SIZE];     /**< Raw 32-byte static public key */
    u8 es_secret[TUNSTAR_RAW_SECRET_SIZE];    /**< Temporary 32-byte ephemeral-static ECDH secret */

    u8 key_auth_rx[TUNSTAR_RAW_KEY_SIZE];     /**< 32-byte RX BLAKE2s authentication key */
    u8 key_enc_rx[TUNSTAR_RAW_KEY_SIZE];      /**< 32-byte RX ChaCha20 encryption key */

    u8 key_auth_tx[TUNSTAR_RAW_KEY_SIZE];     /**< 32-byte TX BLAKE2s authentication key */
    u8 key_enc_tx[TUNSTAR_RAW_KEY_SIZE];      /**< 32-byte TX ChaCha20 encryption key */

    struct peer *peer;                        /**< Owner peer of this session */

    atomic64_t idle_begin_jiffies;            /**< Jiffies of the last valid RX or TX packet (used for keepalive) */

    atomic64_t out_nonce8_last;               /**< Last outgoing nonce counter (lower 8 bytes) */
    struct nonce_filter nonce_filter;         /**< Nonce filter (to prevent replay-attacks) */

    struct kref refcount;                     /**< Reference counter for asynchronous padata lifetime management */
    struct rcu_head rcu;                      /**< RCU callback head for deferred freeing */
};

/**
 * @struct session_table
 * @brief Container managing the RCU-protected sessions
 */
struct session_table
{
    struct session __rcu **sessions; /**< Session array [session_slot_count] */
    u32 session_slot_count;          /**< Total number of session slots (peer_count * 3) */
    atomic64_t session_gen;          /**< Global monotonic session generation counter */
};

/**
 * @brief Allocate the sessions array and initialize the generation counter
 * @param [out] session_table Session table to initialize
 * @param [in] peer_table Peer table used to determine the required slot count
 * @return 0 - on success, -1 - otherwise
  */
int init_session_table(struct session_table *session_table, struct peer_table *peer_table);

/**
 * @brief Destroy all active peer sessions and free the sessions array
 * @note  Must be called after RX/TX packet processing and all handshake workers
 *        are stopped so no concurrent session creation or state access occurs
 * @param [in, out] session_table Session table to clear
 * @param [in, out] peer_table Peer table
 */
void clear_sessions_and_table(struct session_table *session_table, struct peer_table *peer_table);

/**
 * @brief Create a new peer session and register it in the session table
 * @note  The session starts with refcount == 2 (one reference held by the
 *        session table slot, one returned to the caller) and is_ready == 0
 *        until handshake completion. Call unregister_session() to remove it
 *        from the table and release the table reference, and put_session() to
 *        release the caller's reference.
 * @param [in] peer Owner peer of the session
 * @param [in, out] session_table Session table
 * @return New session - on success, NULL - otherwise
 */
struct session * __must_check create_session(struct peer *peer,
                                             struct session_table *session_table);

/**
 * @brief Unregister a session from the session table and drop its table reference
 * @note  Safe to call if the session is NULL or not registered in the table
 *        (returns without doing anything)
 * @param [in] session Session to unregister
 * @param [in, out] session_table Session table
 */
void unregister_session(struct session *session, struct session_table *session_table);

/**
 * @brief Retrieve the current active session of a peer
 * @note  put_session() must be called when finished using the returned session
 * @param [in] peer Target peer
 * @return Active session with incremented refcount, or NULL if none exists
 */
struct session * __must_check get_curr_session_of_peer(struct peer *peer);

/**
 * @brief Look up a session (including pending handshake sessions) by its incoming
 *        session ID in O(1) without locks
 * @note  put_session() must be called when finished using the returned session.
 *        May return a session with is_ready == 0 whose handshake fields are not
 *        populated yet; use get_ready_session_by_session_in_id() for data packets.
 * @param [in] session_in_id Incoming 64-bit session ID
 * @param [in] session_table Session table
 * @return Matching session with incremented refcount, or NULL if not found or expired
 */
struct session * __must_check get_session_by_session_in_id(u64 session_in_id,
                                                           struct session_table *session_table);

/**
 * @brief Look up a ready session (handshake complete) by its incoming session ID
 *        in O(1) without locks
 * @note  put_session() must be called when finished using the returned session.
 *        Checks is_ready with acquire semantics and releases the reference if the
 *        handshake has not completed yet.
 * @param [in] session_in_id Incoming 64-bit session ID
 * @param [in] session_table Session table
 * @return Matching ready session with incremented refcount, or NULL if not found,
 *         not ready, or expired
 */
struct session * __must_check get_ready_session_by_session_in_id(u64 session_in_id,
                                                                 struct session_table *session_table);

/**
 * @brief Decrement the session reference count and schedule RCU-deferred freeing if it reaches 0
 * @param [in] session Peer session
 */
void put_session(struct session *session);

/**
 * @brief Perform a lockless preliminary replay check before queueing a packet for decryption
 * @note  Does not modify the filter state. Safe to call concurrently from RX socket readers
 * @param [in] in_nonce8 Incoming packet nonce counter (must be non-zero)
 * @param [in] nonce_filter Nonce filter of the target session
 * @return true - if the nonce is valid and within the window, false - if zero, stale, or duplicate
 */
bool precheck_nonce_filter(u64 in_nonce8, const struct nonce_filter *nonce_filter);

/**
 * @brief Atomically verify and record an authenticated packet's nonce in the sliding window
 * @note  Must be called strictly after AEAD authentication succeeds, and exclusively from a
 *        single serialized writer context (e.g., padata serial callback)
 * @param [in] in_nonce8 Incoming authenticated packet nonce counter (must be non-zero)
 * @param [in, out] nonce_filter Nonce filter of the target session
 * @return true - if the nonce was accepted and recorded, false - if zero, stale, or duplicate
 */
bool check_and_update_nonce_filter(u64 in_nonce8, struct nonce_filter *nonce_filter);

#endif // TUNSTAR_SESSION_H
