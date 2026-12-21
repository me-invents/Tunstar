/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file flow_rx.h
 * @brief RX packet processing flow for Tunstar
 */

#ifndef TUNSTAR_FLOW_RX_H
#define TUNSTAR_FLOW_RX_H

#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <net/sock.h>

/**
 * @brief NAPI poll callback to dequeue decrypted RX packets and pass them to the OS
 * @param [in, out] napi Peer's NAPI instance
 * @param [in] budget Maximum number of packets to process in a single poll cycle
 * @return Number of processed packets
 */
int napi_poll(struct napi_struct *napi, int budget);

/**
 * @brief UDP tunnel encapsulation callback to intercept and enqueue incoming RX packets
 * @param [in] sk Kernel UDP socket receiving the packet
 * @param [in, out] skb Incoming socket buffer containing the encapsulated packet
 * @return 0 - if the packet was consumed or dropped, >0 - to pass it up to standard UDP socket handling
 */
int udp_encap_rcv(struct sock *sk, struct sk_buff *skb);

#endif // TUNSTAR_FLOW_RX_H
