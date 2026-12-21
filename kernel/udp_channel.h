/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file udp_channel.h
 * @brief UDP transport channel for Tunstar
 */

#ifndef TUNSTAR_UDP_CHANNEL_H
#define TUNSTAR_UDP_CHANNEL_H

#include <linux/net.h>
#include <linux/skbuff.h>
#include <linux/types.h>
#include <net/sock.h>

struct adapter_priv;

/**
 * @brief Create and bind an IPv4 UDP socket for the Tunstar tunnel
 * @param [out] socket Pointer to store the created kernel socket
 * @param [in, out] listening_port Local UDP port to bind to (big-endian)
 * @param [in] priv Adapter private data
 * @return 0 - success, -1 - otherwise
 */
int open_udp_channel(struct socket **socket, __be16 listening_port, struct adapter_priv *priv);

/**
 * @brief Close and release the UDP socket
 * @param [in, out] socket Pointer to the kernel socket to close (set to NULL on completion)
 */
void close_udp_channel(struct socket **socket);

#endif // TUNSTAR_UDP_CHANNEL_H
