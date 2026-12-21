/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file peer.h
 * @brief Tunstar peer management implementation
 */

#ifndef TUNSTAR_PEER_H
#define TUNSTAR_PEER_H

#include <linux/in.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/padata.h>
#include <linux/ptr_ring.h>
#include <linux/rcupdate.h>
#include <linux/seqlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#include <net/dst_cache.h>
#include <net/route.h>

#include "crypto.h"
#include "handshake.h"

/** Size of peer's ring buffer for decrypted payload RX packets (a power of two) */
#define TUNSTAR_PEER_RING_PAYLOAD_RX_SIZE 1024

/** Size of peer's ring buffer for delayed payload TX packets waiting handshake (a power of two) */
#define TUNSTAR_PEER_RING_PAYLOAD_TX_SIZE 128

struct adapter_priv;
struct peer_table;
struct session;
struct session_table;

/**
 * @struct peer
 * @brief Remote VPN peer configuration and runtime session state
 */
struct peer
{
    u32 index;                                /**< Peer index */
    struct adapter_priv *priv;                /**< Adapter private data */

    u8 st_pub_key[TUNSTAR_RAW_KEY_SIZE];      /**< Raw 32-byte static public key */
    u8 ss_secret[TUNSTAR_RAW_SECRET_SIZE];    /**< Precomputed 32-byte static-static ECDH shared secret */

    struct sockaddr_in st_endpoint;           /**< Peer external static IPv4 address and port (non-VPN) */
    struct sockaddr_in act_endpoint;          /**< Peer external active IPv4 address and port (non-VPN) */
    struct dst_cache act_endpoint_cache;      /**< Route cache (per-CPU) */
    u64 act_endpoint_time;                    /**< Timestamp of the packet that updated act_endpoint */
    seqlock_t act_endpoint_seqlock;           /**< Seqlock protecting concurrent writes & reads of active endpoint */

    u32 keepalive;                            /**< Keepalive idle delay (in seconds) */

    struct session __rcu *curr_session;       /**< Current VPN session */
    struct session __rcu *prev_session;       /**< Previous VPN session */

    struct hs_cb hs_cb;                       /**< Peer handshake control block */
    u8 last_tai64n[12];                       /**< Timestamp of the last valid RX handshake packet (big-endian) */

    struct workqueue_struct *wq_peer_mgmt;    /**< Workqueue for peer management tasks (handshake, rekey, keepalive) */
    struct delayed_work work_peer_hs;         /**< Delayed work for peer handshake */
    struct work_struct work_sessions_rotate;  /**< Work for rotating a confirmed inbound handshake session */
    struct delayed_work work_keepalive;       /**< Delayed work for outgoing keepalive packets */

    struct mutex mgmt_lock;                   /**< Mutex protecting handshake control block and session rotations */

    struct ptr_ring ring_peer_payload_rx;     /**< MPSC peer ring buffer for decrypted payload RX packets */
    struct napi_struct napi;                  /**< NAPI instance for RX polling */

    struct ptr_ring ring_peer_payload_tx;     /**< MPMC peer ring buffer for delayed payload TX packets waiting handshake */
    struct padata_shell *padata_shell_rx;     /**< padata RX shell for parallel packet processing */
    struct padata_shell *padata_shell_tx;     /**< padata TX shell for parallel packet processing */

    int cb_cpu_rx;                            /**< CPU ID for serial RX padata callbacks */
    int cb_cpu_tx;                            /**< CPU ID for serial TX padata callbacks */

    struct hlist_node st_pub_key_hashes_node; /**< Hash table node for public key lookup */
    struct list_head peer_list_node;          /**< Linked list node for the peer table */
};

/**
 * @brief Add a new peer to the peer table
 * @note  Must only be called when the adapter is not being destroyed and is not
 *        in the link-up state. This is enforced by the Generic Netlink handler.
 * @param [in] priv Adapter private data
 * @param [in] st_pub_key_b64 Base64 44-byte static public key
 * @param [in] st_endpoint Peer external static IPv4 address and port
 * @param [in] keepalive Keepalive idle delay
 * @return 0 - on success, otherwise a negative error code
 */
int add_peer(struct adapter_priv *priv,
             const char *st_pub_key_b64,
             const struct sockaddr_in *st_endpoint,
             u32 keepalive);

/**
 * @brief Remove peer from the peer table and delete it
 * @note  Since a peer can only be removed while the network adapter is link-down,
 *        network traffic is guaranteed to be stopped. There is no need to check for
 *        open sessions, flush ring_peer_payload_rx, or stop work_peer_hs and
 *        work_keepalive. The peer struct fields can be freed in any order without
 *        additional synchronization.
 * @param peer Peer to be removed
 * @param peer_table Peer table
 */
void remove_peer(struct peer *peer, struct peer_table *peer_table);

/**
 * @brief Retrieve a consistent tuple of the peer's active endpoint, source IPv4 address, and route
 * @note  Safe to call from both process and softirq contexts. On success, the caller
 *        acquires a reference to the returned route and must release it via ip_rt_put().
 * @param [out] rt Resolved IPv4 routing table entry
 * @param [out] act_endpoint Peer's active endpoint
 * @param [out] saddr Resolved source IPv4 address
 * @param [in, out] peer Peer
 * @return true - if a valid route was found and matched the active endpoint, false - otherwise
 */
bool find_peer_route_and_act_endpoint(struct rtable **rt,
                                      struct sockaddr_in *act_endpoint,
                                      __be32 *saddr,
                                      struct peer *peer);

/**
 * @brief Drain and free all queued packets from the peer's TX payload ring
 * @note  The caller must ensure that no new packets can be enqueued into
 *        ring_peer_data_tx (e.g., by invalidating the session/key) and wait for
 *        all RCU readers to finish via synchronize_rcu() before calling this
 *        function.
 * @param [in, out] peer Peer
 */
void drain_ring_peer_payload_tx(struct peer *peer);

/**
 * @brief Cancel all background management workers for a peer
 * @note  Must be called during adapter teardown after all TX/RX packets have
 *        drained and no external events can schedule new management tasks.
 *        Cancels work_peer_hs, work_sessions_rotate, and work_keepalive
 *        synchronously in dependency order so upstream workers cannot re-arm
 *        downstream ones.
 * @param [in, out] peer Peer
 */
void stop_peer_mgmt(struct peer *peer);

/**
 * @brief Detach and destroy all active and handshake sessions associated with a peer
 * @note  Must be called with peer->mgmt_lock held when invoked during active traffic.
 *        During adapter teardown, locking is unnecessary provided all peer management
 *        workers have already been stopped.
 * @param [in, out] peer Peer
 * @param [in, out] session_table Session table
 */
void clear_peer_sessions(struct peer *peer, struct session_table *session_table);

#endif // TUNSTAR_PEER_H
