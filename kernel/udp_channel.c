/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file udp_channel.c
 * @brief UDP transport channel for Tunstar
 */

#include "udp_channel.h"

#include <linux/in.h>
#include <linux/printk.h>
#include <net/udp_tunnel.h>

#include "adapter.h"
#include "compat.h"
#include "flow_rx.h"

int open_udp_channel(struct socket **socket, __be16 listening_port, struct adapter_priv *priv)
{
    int res;

    // Create socket
    res = sock_create_kern(&init_net, AF_INET, SOCK_DGRAM, IPPROTO_UDP, socket);

    if (res)
    {
        pr_err("Tunstar: failed to create UDP socket: %d\n", res);
        *socket = NULL;
        return -1;
    }

    struct sock *sk = (*socket)->sk;

    // Increase send buffer to prevent -ENOBUFS drops under multi-core TX bursts
    // (sk_rcvbuf is not needed since encap_rcv intercepts packets before sk_receive_queue)
    lock_sock(sk);
    sk->sk_sndbuf = 16 * 1024 * 1024;
    sk->sk_userlocks |= SOCK_SNDBUF_LOCK;
    release_sock(sk);

    // Bind socket
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = listening_port;

    res = COMPAT_KERNEL_BIND(*socket, &local, sizeof(local));

    if (res)
    {
        pr_err("Tunstar: failed to bind UDP socket: %d\n", res);

        if (*socket)
        {
            sock_release(*socket);
            *socket = NULL;
        }

        return -1;
    }

    // Register UDP encapsulation callback to intercept incoming tunnel packets in softirq
    struct udp_tunnel_sock_cfg tunnel_cfg = {
        .sk_user_data = priv,
        .encap_type = 1,
        .encap_rcv = udp_encap_rcv,
    };

    COMPAT_SETUP_UDP_TUNNEL_SOCK(&init_net, sk, &tunnel_cfg);

    return 0;
}

void close_udp_channel(struct socket **socket)
{
    if (*socket)
    {
        // Safely unregister encap_rcv, synchronize RCU, and release the socket
        udp_tunnel_sock_release(*socket);

        *socket = NULL;
    }

    return;
}
