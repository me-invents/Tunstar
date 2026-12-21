/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file adapter.c
 * @brief Tunstar network adapter implementation
 */

#include "adapter.h"

#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/printk.h>
#include <linux/sprintf.h>
#include <linux/string.h>
#include <linux/udp.h>
#include <net/addrconf.h>
#include <net/sock.h>

#include "flow_tx.h"
#include "handshake.h"
#include "peer.h"
#include "udp_channel.h"

/**
 * @brief Global round-robin CPU counter shared across all Tunstar adapters
 */
static atomic_t tunstar_cpu_rr = ATOMIC_INIT(0);

int get_next_online_cpu(void)
{
    // Get the next sequential index among online CPUs
    unsigned index = (unsigned)atomic_inc_return(&tunstar_cpu_rr) % num_online_cpus();

    // Find the corresponding actual CPU ID in cpu_online_mask
    unsigned cpu = cpumask_first(cpu_online_mask);

    for (unsigned i = 0; i < index; ++i)
    {
        cpu = cpumask_next(cpu, cpu_online_mask);

        if (cpu >= nr_cpu_ids)
            cpu = cpumask_first(cpu_online_mask);
    }

    return (int)cpu;
}

/**
 * @brief Initialize network adapter resources upon registration
 * @param [in, out] dev Adapter being initialized
 * @return 0 - on success, negative error code - otherwise (e.g., -ENOMEM)
 */
static int adapter_init(struct net_device *dev)
{
    int res;

    struct adapter_priv *priv = netdev_priv(dev);

    priv->dev = dev;

    init_peer_table(&priv->peer_table);

    priv->wq_adapter_mgmt = alloc_workqueue("%s-wq_adapter_mgmt",
                                            WQ_UNBOUND | WQ_MEM_RECLAIM | WQ_HIGHPRI,
                                            0,
                                            priv->dev->name);

    if (!priv->wq_adapter_mgmt)
    {
        pr_err("Tunstar: failed to allocate management workqueue for adapter\n");
        return -ENOMEM;
    }

    INIT_WORK(&priv->work_adapter_hs, do_work_adapter_hs);

    res = ptr_ring_init(&priv->ring_adapter_hs_rx, TUNSTAR_ADAPTER_RING_HS_RX_SIZE, GFP_KERNEL);

    if (res != 0)
    {
        pr_err("Tunstar: failed to initialize adapter handshake RX ring\n");
        goto err_ring_adapter_hs_rx;
    }

    char padata_ctx_cache_name[IFNAMSIZ + 24];
    snprintf(padata_ctx_cache_name, sizeof(padata_ctx_cache_name), "%s-padata-ctx-cache", dev->name);

    priv->padata_ctx_cache = kmem_cache_create(padata_ctx_cache_name,
                                               sizeof(struct padata_ctx),
                                               __alignof__(struct padata_ctx),
                                               SLAB_HWCACHE_ALIGN,
                                               NULL);

    if (!priv->padata_ctx_cache)
    {
        pr_err("Tunstar: failed to allocate padata context cache\n");
        res = -ENOMEM;
        goto err_padata_ctx_cache;
    }

    char pinst_name[IFNAMSIZ + 16];
    snprintf(pinst_name, sizeof(pinst_name), "%s-padata", dev->name);
    priv->pinst = padata_alloc(pinst_name);

    if (!priv->pinst)
    {
        pr_err("Tunstar: failed to allocate padata instance\n");
        res = -ENOMEM;
        goto err_pinst;
    }

    init_completion(&priv->pkts_done);

    return 0;

err_pinst:
    kmem_cache_destroy(priv->padata_ctx_cache);

err_padata_ctx_cache:
    ptr_ring_cleanup(&priv->ring_adapter_hs_rx, NULL);

err_ring_adapter_hs_rx:
    destroy_workqueue(priv->wq_adapter_mgmt);
    return res;
}

/**
 * @brief Clean up and free network adapter resources upon unregistration
 * @param [in, out] dev Adapter being uninitialized
 */
static void adapter_uninit(struct net_device *dev)
{
    struct adapter_priv *priv = netdev_priv(dev);

    clear_peer_table(&priv->peer_table);

    padata_free(priv->pinst);
    kmem_cache_destroy(priv->padata_ctx_cache);

    destroy_workqueue(priv->wq_adapter_mgmt);

    ptr_ring_cleanup(&priv->ring_adapter_hs_rx, NULL);
}

/**
 * @brief Release callback invoked when all in-flight packet references are dropped
 * @param [in] pkts_ref Per-CPU reference counter
 */
static void pkts_done_callback(struct percpu_ref *pkts_ref)
{
    struct adapter_priv *priv = container_of(pkts_ref, struct adapter_priv, pkts_ref);

    complete(&priv->pkts_done);
}

/**
 * @brief Initialize per-CPU reference counter for tracking in-flight packets
 * @param [in] priv Adapter private data
 * @return 0 - success, -1 - otherwise
 */
static int init_pkts_ref(struct adapter_priv *priv)
{
    reinit_completion(&priv->pkts_done);

    if (percpu_ref_init(&priv->pkts_ref, pkts_done_callback, 0, GFP_KERNEL) != 0)
    {
        pr_err("Tunstar: failed to allocate per-CPU reference counter\n");
        return -1;
    }

    return 0;
}

/**
 * @brief Bring the Tunstar adapter up
 * @param [in, out] dev Tunstar adapter
 * @return 0 - success, -1 - otherwise
 */
static int adapter_open(struct net_device *dev)
{
    // Disable IPv6 (under the RTNL mutex, rcu_read_lock() is not needed)
    struct inet6_dev *idev = __in6_dev_get(dev);

    if (idev)
        WRITE_ONCE(idev->cnf.disable_ipv6, 1);

    struct adapter_priv *priv = netdev_priv(dev);

    // Initialize per-CPU reference counter
    if (init_pkts_ref(priv) != 0)
        return -1;

    if (init_session_table(&priv->session_table, &priv->peer_table) != 0)
        goto err_session_table;

    if (open_udp_channel(&priv->socket, priv->listening_port, priv) != 0)
        goto err_udp_channel;

    // Set adapter fwmark
    WRITE_ONCE(priv->socket->sk->sk_mark, priv->fwmark);

    netif_carrier_on(dev);

    return 0;

err_udp_channel:
    clear_sessions_and_table(&priv->session_table, &priv->peer_table);

err_session_table:
    percpu_ref_exit(&priv->pkts_ref);
    return -1;
}

/**
 * @brief Drain and free all queued packets from the adapter's handshake RX ring
 * @param [in] priv Adapter private data
 */
static void drain_ring_adapter_hs_rx(struct adapter_priv *priv)
{
    struct sk_buff *skb;

    while ((skb = ptr_ring_consume_bh(&priv->ring_adapter_hs_rx)) != NULL)
    {
        kfree_skb(skb);

        local_bh_disable();
        percpu_ref_put(&priv->pkts_ref);
        local_bh_enable();

        DEV_STATS_INC(priv->dev, rx_dropped);
    }
}

/**
 * @brief Bring the Tunstar adapter down
 * @param [in, out] dev Tunstar adapter
 * @return 0 - success, -1 - otherwise
 */
static int adapter_stop(struct net_device *dev)
{
    netif_carrier_off(dev);

    struct adapter_priv *priv = netdev_priv(dev);

    // Block new packets from entering the TX/RX pipelines (tryget_live -> false, is_dying -> true)
    percpu_ref_kill(&priv->pkts_ref);

    // Wait for an RCU grace period. Since both the TX entry (proc_packet_tx) and RX entry
    // (udp_encap_rcv) execute in softirq (BH) context without sleeping, they cannot pass
    // through an RCU quiescent state until they complete. This guarantees that any packet
    // that passed tryget_live() prior to percpu_ref_kill() has finished enqueuing into
    // ring_peer_data_tx or ring_adapter_hs_rx, and no new packets will ever be enqueued again.
    synchronize_rcu();

    // Drain all pending packet rings (ring_adapter_hs_rx and each peer's ring_peer_data_tx) and
    // release their held pkts_ref references
    drain_ring_adapter_hs_rx(priv);

    struct peer_table *peer_table = &priv->peer_table;
    struct peer *peer;

    list_for_each_entry(peer, &peer_table->peer_list, peer_list_node)
    {
        drain_ring_peer_payload_tx(peer);
    }

    // Wait for all remaining in-flight packets in TX/RX pipelines to finish
    // (they may still trigger management workers, but can no longer enqueue packets)
    wait_for_completion(&priv->pkts_done);
    percpu_ref_exit(&priv->pkts_ref);

    // All packets have drained; safely cancel all management workers
    cancel_work_sync(&priv->work_adapter_hs);

    list_for_each_entry(peer, &peer_table->peer_list, peer_list_node)
    {
        stop_peer_mgmt(peer);
    }

    close_udp_channel(&priv->socket);

    clear_sessions_and_table(&priv->session_table, &priv->peer_table);

    return 0;
}

/**
 * @brief Transmit an outgoing packet
 * @param [in] skb Packet to transmit
 * @param [in] dev Tunstar adapter
 * @return NETDEV_TX_OK
 */
static netdev_tx_t adapter_tx(struct sk_buff *skb, struct net_device *dev)
{
    // Currently only IPv4 is supported
    if (skb->protocol != htons(ETH_P_IP))
    {
        pr_err("Tunstar: unsupported protocol 0x%04x\n", ntohs(skb->protocol));
        kfree_skb(skb);
        DEV_STATS_INC(dev, tx_dropped);
        return NETDEV_TX_OK;
    }

    proc_pkt_payload_tx(skb, dev);

    return NETDEV_TX_OK;
}

int set_adapter_params(struct adapter_priv *priv, const char *st_priv_key_b64, __be16 listening_port)
{
    if (listening_port == 0)
    {
        pr_err("Tunstar: failed to set parameters: invalid listening port\n");
        return -EINVAL;
    }

    priv->listening_port = listening_port;

    if (decode_key_b64_to_raw(st_priv_key_b64, priv->st_priv_key) != 0 ||
        get_pub_key_from_priv_key(priv->st_pub_key, priv->st_priv_key) != 0)
    {
        pr_err("Tunstar: failed to set parameters: invalid private key\n");

        if (priv->st_priv_key[0])
            memzero_32bytes_raw(priv->st_priv_key);

        return -EINVAL;
    }

    return 0;
}

void set_adapter_fwmark(struct adapter_priv *priv, u32 fwmark)
{
    // Synchronization when accessing priv->fwmark and priv->socket is not required here,
    // as these fields are only modified during Rtnl or Genl requests. Furthermore,
    // Genl always acquires the rtnl_lock, which precludes concurrent access.

    priv->fwmark = fwmark;

    if (priv->socket)
    {
        WRITE_ONCE(priv->socket->sk->sk_mark, fwmark);
        struct sock *sk = priv->socket->sk;
        sk_dst_reset(sk);
    }
}

u32 get_adapter_fwmark(struct adapter_priv *priv)
{
    u32 fwmark = priv->fwmark;

    return fwmark;
}

/**
 * @brief Tunstar network device (adapter) operations
 */
static const struct net_device_ops adapter_ops = {
    .ndo_init = adapter_init,
    .ndo_uninit = adapter_uninit,
    .ndo_open = adapter_open,
    .ndo_stop = adapter_stop,
    .ndo_start_xmit = adapter_tx,
};

void adapter_setup(struct net_device *dev)
{
    dev->netdev_ops = &adapter_ops; // Network device (adapter) callbacks

    dev->type = ARPHRD_NONE;  // Pure L3/IP device (no L2 framing)
    dev->flags = IFF_NOARP;   // Disable ARP protocol
    dev->addr_len = 0;        // No hardware (MAC) address
    dev->hard_header_len = 0; // L2 header length is 0

    dev->priv_flags |= IFF_NO_QUEUE; // Bypass qdisc buffering for direct TX (no netif_start_queue(dev), etc.)
    dev->lltx = true;                // Lockless TX: skip kernel queue spinlock (ndo_start_xmit runs concurrently)

    dev->min_mtu = 576;      // Minimal MTU
    dev->max_mtu = 1380;     // Maximum MTU (with some headroom for PPPoE, VLANs, mobile networks, etc.)
    dev->mtu = dev->max_mtu; // Default MTU

    dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS; // Statistics

    dev->needs_free_netdev = true; // Automatically free net_device upon unregistration

    // Reserve headroom for outer encapsulation (LL_MAX_HEADER + IPv4 + UDP + protocol header)
    dev->needed_headroom = LL_MAX_HEADER +
                           sizeof(struct iphdr) +
                           sizeof(struct udphdr) +
                           sizeof(struct pkt_tun_hdr);
}
