/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file handshake.h
 * @brief Handshake state definitions and workers
 */

#ifndef TUNSTAR_HANDSHAKE_H
#define TUNSTAR_HANDSHAKE_H

#include <linux/workqueue.h>

/** Size of adapter's ring buffer for handshake RX packets (a power of two) */
#define TUNSTAR_ADAPTER_RING_HS_RX_SIZE 1024

/** Maximum number of incoming handshake packets processed per worker invocation */
#define TUNSTAR_HS_RX_BUDGET 64

/** Maximum number of handshake initiation attempts (1 initial + 4 retries) */
#define TUNSTAR_HS_MAX_ATTEMPTS 5

/** Handshake base retransmit delay (ms) */
#define TUNSTAR_HS_BASE_DELAY 500

/** Handshake retransmit timeout for a given attempt (ms) */
#define TUNSTAR_HS_DELAY(attempt_no) (TUNSTAR_HS_BASE_DELAY << ((attempt_no) - 1))

/** Maximum jitter before the final handshake attempt (ms) */
#define TUNSTAR_HS_MAX_JITTER 1000

/** Total worst-case handshake duration across all attempts (ms)
    Sum of geometric progression: base * (2^N - 1) + jitter + RTT margin.
    For base = 500, N = 5: 500 * (32 - 1) + 1000 = 16500 ms.
 */
#define TUNSTAR_HS_TOTAL_TIMEOUT \
    ((TUNSTAR_HS_BASE_DELAY * ((1ULL << TUNSTAR_HS_MAX_ATTEMPTS) - 1)) + TUNSTAR_HS_MAX_JITTER)

/**
 * @enum hs_state
 * @brief States of the peer handshake and session lifecycle
 */
enum hs_state
{
    TUNSTAR_HS_STATE_IDLE = 0,          /**< No active handshake or session */
    TUNSTAR_HS_STATE_REQ_SENT,          /**< Handshake request sent, awaiting reply (retransmitting) */
    TUNSTAR_HS_STATE_REP_SENT,          /**< Handshake reply sent, awaiting first valid tunnel packet */
    TUNSTAR_HS_STATE_SESSION_INITIATOR, /**< Session established (initiator), awaiting rekey */
    TUNSTAR_HS_STATE_SESSION_RESPONDER, /**< Session established (responder), awaiting peer's rekey */
};

struct session;

/**
 * @struct hs_cb
 * @brief Control block of an ongoing cryptographic handshake
 */
struct hs_cb
{
    enum hs_state hs_state;           /**< Current handshake state */
    struct session __rcu *hs_session; /**< Pending VPN session being negotiated */
    unsigned int attempt_no;          /**< Current transmission attempt number (1, 2, 3, ...) */
};

/**
 * @brief Workqueue handler for processing incoming handshake request and reply packets
 *        from the adapter handshake ring
 * @note  Executed in process context via priv->wq_adapter_mgmt
 * @param [in] work Work item embedded in struct adapter_priv (work_adapter_hs)
 */
void do_work_adapter_hs(struct work_struct *work);

/**
 * @brief Workqueue handler for rotating a confirmed inbound handshake session
 * @note  Executed in process context via peer->wq_peer_mgmt. Verifies that the
 *        pending inbound handshake session still exists and is marked as confirmed,
 *        rotates it into curr_session, and re-arms the peer handshake watchdog for rekey.
 * @param [in] work Work item embedded in struct peer (work_sessions_rotate)
 */
void do_work_sessions_rotate(struct work_struct *work);

/**
 * @brief Workqueue handler for peer handshake lifecycle and timeouts
 * @note  Executed in process context via peer->wq_peer_mgmt. Drives initial
 *        session establishment, retransmission backoff, initiator-driven
 *        rekeying, and expiration timeouts for unconfirmed or peer-initiated
 *        sessions.
 * @param [in] work Work item embedded in struct peer (work_peer_hs)
 */
void do_work_peer_hs(struct work_struct *work);

#endif // TUNSTAR_HANDSHAKE_H
