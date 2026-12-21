/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file adapter.h
 * @brief Tunstar network adapter implementation
 */

#ifndef TUNSTAR_ADAPTER_H
#define TUNSTAR_ADAPTER_H

#include <linux/completion.h>
#include <linux/in.h>
#include <linux/net.h>
#include <linux/netdevice.h>
#include <linux/padata.h>
#include <linux/percpu-refcount.h>
#include <linux/ptr_ring.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "crypto.h"
#include "peer_table.h"
#include "protocol.h"
#include "session.h"

/**
 * @struct padata_ctx
 * @brief Per-packet context passed through parallel padata workers
 */
struct padata_ctx
{
    struct padata_priv padata;       /**< Embedded padata private structure (job) */
    struct sk_buff *skb;             /**< Packet buffer being processed */
    struct adapter_priv *priv;       /**< Private Tunstar adapter data */
    struct session *session;         /**< Session */
    u64 nonce8;                      /**< Nonce (8 byte) (in_nonce8 - RX; out_nonce8 - TX) */
    enum pkt_tun_type pkt_tun_type;  /**< Type of tunnel packet (TUNSTAR_PKT_PAYLOAD or TUNSTAR_PKT_KEEPALIVE) */

    struct sockaddr_in pkt_endpoint; /**< Source endpoint of incoming packet (RX packets only) */

    unsigned pkt_len;                /**< Packet length (TX packets only) */
};

/**
 * @struct adapter_priv
 * @brief Private Tunstar adapter data
 */
struct adapter_priv
{
    struct net_device *dev;                   /**< Tunstar adapter */

    u8 st_priv_key[TUNSTAR_RAW_KEY_SIZE];     /**< Raw 32-byte static private key */
    u8 st_pub_key[TUNSTAR_RAW_KEY_SIZE];      /**< Raw 32-byte static public key */

    __be16 listening_port;                    /**< UDP listening port */
    u32 fwmark;                               /**< Socket fwmark */

    struct peer_table peer_table;             /**< Peer table */
    struct session_table session_table;       /**< Session table */

    struct workqueue_struct *wq_adapter_mgmt; /**< Workqueue for adapter management RX tasks (handshake) */
    struct work_struct work_adapter_hs;       /**< Work for incoming handshake requests and replies */
    struct ptr_ring ring_adapter_hs_rx;       /**< MPMC adapter ring buffer for handshake RX packets */

    struct padata_instance *pinst;            /**< padata instance */
    struct kmem_cache *padata_ctx_cache;      /**< Slab cache for padata context (both RX and TX) */

    struct percpu_ref pkts_ref;               /**< Per-CPU reference counter for packets in flight */
    struct completion pkts_done;              /**< Completion signaled when all in-flight packets finished */

    struct socket *socket;                    /**< UDP socket */
};

/**
 * @brief Select the next online CPU in a round-robin manner
 * @return Online CPU ID
 */
int get_next_online_cpu(void);

/**
 * @brief Set cryptographic and listening parameters for the specified Tunstar adapter
 * @note  Must be called only when the adapter is not being unregistered and is not linked up.
 *        This precondition is enforced by the Generic Netlink handler.
 * @param [in, out] priv Adapter private data
 * @param [in] st_priv_key_b64 Base64 44-byte static private key
 * @param [in] listening_port UDP listening port
 * @return 0 - success, otherwise a negative error code
 */
int set_adapter_params(struct adapter_priv *priv, const char *st_priv_key_b64, __be16 listening_port);

/**
 * @brief Set fwmark for the specified Tunstar adapter
 *        The value is stored even when the link is down and
 *        will be applied to the UDP socket on the next link up.
 * @note  Must be called only when the adapter is not being unregistered.
 *        This precondition is enforced by the Generic Netlink handler.
 * @param [in, out] priv Adapter private data
 * @param [in] fwmark Socket fwmark value
 */
void set_adapter_fwmark(struct adapter_priv *priv, u32 fwmark);

/**
 * @brief Get fwmark of the specified Tunstar adapter
 * @param [in] priv Adapter private data
 * @return Current fwmark value
 */
u32 get_adapter_fwmark(struct adapter_priv *priv);

/**
 * @brief Initialize Tunstar adapter.
 * @param [in, out] dev Tunstar adapter to initialize
 */
void adapter_setup(struct net_device *dev);

#endif // TUNSTAR_ADAPTER_H
