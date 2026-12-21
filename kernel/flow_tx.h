/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file flow_tx.h
 * @brief TX packet processing flow for Tunstar
 */

#ifndef TUNSTAR_FLOW_TX_H
#define TUNSTAR_FLOW_TX_H

#include <linux/netdevice.h>
#include <linux/skbuff.h>

struct peer;
struct session;

/**
 * @brief Process outgoing IPv4 payload packet for transmission over the Tunstar tunnel
 * @param [in, out] skb Outgoing packet buffer (ownership is transferred to this function)
 * @param [in] dev Tunstar adapter
 */
void proc_pkt_payload_tx(struct sk_buff *skb, struct net_device *dev);

/**
 * @brief Drain and transmit queued outbound payload packets using the specified session
 * @param [in] peer Peer
 * @param [in] session Session to transmit through
 */
void proc_ring_peer_payload_tx(struct peer *peer, struct session *session);

/**
 * @brief Process outgoing IPv4 keepalive packet for transmission over the Tunstar tunnel
 * @param [in, out] skb Outgoing keepalive packet buffer (ownership is transferred to this function)
 * @param [in] peer Peer
 * @param [in] session Session to transmit through (has to be peer's current session)
 */
void proc_pkt_keepalive_tx(struct sk_buff *skb, struct peer *peer, struct session *session);

#endif // TUNSTAR_FLOW_TX_H
