/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file flow_tx.c
 * @brief TX packet processing flow for Tunstar
 */

#include "flow_tx.h"

#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/container_of.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/jiffies.h>
#include <linux/padata.h>
#include <linux/ptr_ring.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <linux/workqueue.h>
#include <net/route.h>
#include <net/udp_tunnel.h>

#include "adapter.h"
#include "compat.h"
#include "peer.h"
#include "peer_table.h"
#include "protocol.h"
#include "session.h"

static void proc_padata_parallel_tx(struct padata_priv *padata)
{
    struct padata_ctx *ctx = container_of(padata, struct padata_ctx, padata);
    struct sk_buff *skb = ctx->skb;

    if (unlikely(skb_linearize(skb) != 0))
    {
        padata->info = -ENOMEM;
        goto do_serial;
    }

    // Ensure there is enough space in the headroom
    if (unlikely(skb_cow_head(skb, ETH_HLEN +
                                      sizeof(struct iphdr) +
                                      sizeof(struct udphdr) +
                                      sizeof(struct pkt_tun_hdr)) != 0))
    {
        padata->info = -ENOMEM;
        goto do_serial;
    }

    // Fill in the protocol header
    // (up to this point, skb->data is guaranteed to point to the iphdr of the incoming packet,
    // will then point to pkt_tun_hdr)
    struct pkt_tun_hdr *pkt_tun_hdr = skb_push(skb, sizeof(struct pkt_tun_hdr));

    u32 pkt_type = TUNSTAR_PKT_TUN;
    memcpy(&pkt_tun_hdr->pkt_type, &pkt_type, sizeof(pkt_tun_hdr->pkt_type));

    struct session *session = ctx->session;

    u64 session_id = session->session_out_id;
    memcpy(&pkt_tun_hdr->session_id, &session_id, sizeof(pkt_tun_hdr->session_id));

    u64 out_nonce8 = ctx->nonce8;
    memcpy(&pkt_tun_hdr->nonce8, &out_nonce8, sizeof(out_nonce8));

    encrypt_pkt_tun(pkt_tun_hdr->auth_tag,
                    (const u8 *)pkt_tun_hdr, sizeof(struct pkt_tun_hdr) - TUNSTAR_AUTH_TAG_SIZE,
                    skb->data + sizeof(struct pkt_tun_hdr), skb->len - sizeof(struct pkt_tun_hdr),
                    out_nonce8,
                    session->key_auth_tx,
                    session->key_enc_tx);

    padata->info = 0;

do_serial:
    padata_do_serial(padata);
}

static void proc_padata_serial_tx(struct padata_priv *padata)
{
    // Read pointers and values before freeing ctx
    struct padata_ctx *ctx = container_of(padata, struct padata_ctx, padata);
    struct sk_buff *skb = ctx->skb;
    struct adapter_priv *priv = ctx->priv;
    struct session *session = ctx->session;
    unsigned packet_len = ctx->pkt_len;
    enum pkt_tun_type pkt_tun_type = ctx->pkt_tun_type;
    int status = padata->info;

    kmem_cache_free(priv->padata_ctx_cache, ctx);

    if (unlikely(status != 0))
        goto err_drop;

    // Find active endpoint and route
    struct rtable *rt;
    struct sockaddr_in act_endpoint;
    __be32 saddr;

    if (!find_peer_route_and_act_endpoint(&rt, &act_endpoint, &saddr, session->peer))
        goto err_drop;

    // Detach skb from the socket, flush routes, and clear conntrack
    // (defer until right before transmission so socket memory accounting tracks backpressure)
    skb_scrub_packet(skb, true);
    skb_orphan(skb);

    // Update TX statistics (only payload packets)
    if (pkt_tun_type == TUNSTAR_PKT_PAYLOAD)
        dev_sw_netstats_tx_add(priv->dev, 1, packet_len);

    // Update at most once per second to avoid cache-line bouncing under high load
    u64 now = get_jiffies_64();
    u64 last = atomic64_read(&session->idle_begin_jiffies);

    if (time_after64(now, last + HZ))
        atomic64_set(&session->idle_begin_jiffies, now);

    put_session(session);

    // Disable automatic stats accounting in iptunnel_xmit()
    skb->dev = NULL;

    COMPAT_UDP_TUNNEL_XMIT_SKB(rt,
                               priv->socket->sk,
                               skb,
                               saddr,
                               act_endpoint.sin_addr.s_addr,
                               0,                            // TOS
                               ip4_dst_hoplimit(&rt->dst),   // TTL
                               0,                            // Fragmentation allowed
                               priv->listening_port,
                               act_endpoint.sin_port,
                               false,                        // Socket and interface in the same netns
                               false,                        // Calculate UDP checksum
                               0);                           // IP Control Block flags

    percpu_ref_put(&priv->pkts_ref);

    return;

err_drop:
    put_session(session);
    kfree_skb(skb);
    percpu_ref_put(&priv->pkts_ref);

    if (pkt_tun_type == TUNSTAR_PKT_PAYLOAD)
        DEV_STATS_INC(priv->dev, tx_dropped);
}

/**
 * @brief Submit a prepared TX packet to the padata parallel processing pipeline
 * @param [in, out] skb Socket buffer (TX packet)
 * @param [in] pkt_tun_type The type of tunnel packet
 * @param [in] peer Peer
 * @param [in] session Session
 * @param [in] priv Adapter private data
 */
static void submit_skb_to_padata_tx(struct sk_buff *skb,
                                    enum pkt_tun_type pkt_tun_type,
                                    struct peer *peer,
                                    struct session *session,
                                    struct adapter_priv *priv)
{
    struct padata_ctx *ctx = kmem_cache_alloc(priv->padata_ctx_cache, GFP_ATOMIC);

    if (unlikely(!ctx))
        goto err_drop;

    memset(&ctx->padata, 0, sizeof(ctx->padata));
    ctx->padata.parallel = proc_padata_parallel_tx;
    ctx->padata.serial = proc_padata_serial_tx;
    ctx->priv = priv;
    ctx->skb = skb;
    ctx->session = session;
    ctx->nonce8 = atomic64_inc_return(&session->out_nonce8_last);
    ctx->pkt_tun_type = pkt_tun_type;
    ctx->pkt_len = skb->len;

    int cb_cpu = READ_ONCE(peer->cb_cpu_tx);

    if (unlikely(!cpu_online(cb_cpu)))
    {
        cb_cpu = get_next_online_cpu();
        WRITE_ONCE(peer->cb_cpu_tx, cb_cpu);
    }

    if (unlikely(padata_do_parallel(peer->padata_shell_tx, &ctx->padata, &cb_cpu) != 0))
    {
        kmem_cache_free(priv->padata_ctx_cache, ctx);
        goto err_drop;
    }

    return;

err_drop:
    put_session(session);
    kfree_skb(skb);
    percpu_ref_put(&priv->pkts_ref);

    if (pkt_tun_type == TUNSTAR_PKT_PAYLOAD)
        DEV_STATS_INC(priv->dev, tx_dropped);
}

void proc_pkt_payload_tx(struct sk_buff *skb, struct net_device *dev)
{
    struct adapter_priv *priv = netdev_priv(dev);

    // Check whether the adapter is in the process of stopping
    // (i.e., whether a packet can be submitted to the TX pipeline)
    if (unlikely(!percpu_ref_tryget_live(&priv->pkts_ref)))
    {
        kfree_skb(skb);
        DEV_STATS_INC(dev, tx_dropped);
        return;
    }

    // Guarantee that at least 20 bytes of the IP header are available contiguously
    if (!pskb_may_pull(skb, sizeof(struct iphdr)))
        goto err_drop;

    // Fetch ip_hdr strictly after pskb_may_pull(), as it may reallocate the skb head
    struct iphdr *iph = ip_hdr(skb);

    __be32 dst_ip;
    memcpy(&dst_ip, &iph->daddr, sizeof(dst_ip));

    struct peer *peer = find_peer_by_ip(dst_ip, &priv->peer_table);

    if (!peer)
        goto err_drop;

    struct session *curr_session = get_curr_session_of_peer(peer);

    // If there is no session
    if (!curr_session)
    {
        bool has_st_endpoint = peer->st_endpoint.sin_addr.s_addr != 0 &&
                               peer->st_endpoint.sin_port != 0;

        bool hs_in_progress = (rcu_access_pointer(peer->hs_cb.hs_session) != NULL);

        // If no static edpoint (nowhere to send handshake) and no handshake in progress
        if (!has_st_endpoint && !hs_in_progress)
            goto err_drop;

        // Enqueue the packet into the peer's TX ring; if full, drop the oldest packet from the head
        if (unlikely(ptr_ring_produce(&peer->ring_peer_payload_tx, skb) != 0))
        {
            struct sk_buff *old_skb = ptr_ring_consume(&peer->ring_peer_payload_tx);

            if (old_skb)
            {
                kfree_skb(old_skb);
                percpu_ref_put(&priv->pkts_ref);
                DEV_STATS_INC(dev, tx_dropped);
            }

            // Retry after freeing a slot; if another TX CPU already claimed it, drop the current packet
            if (unlikely(ptr_ring_produce(&peer->ring_peer_payload_tx, skb) != 0))
            {
                kfree_skb(skb);
                percpu_ref_put(&priv->pkts_ref);
                DEV_STATS_INC(dev, tx_dropped);
            }
        }

        if (has_st_endpoint && !hs_in_progress)
            queue_delayed_work(peer->wq_peer_mgmt, &peer->work_peer_hs, 0);

        return;
    }

    submit_skb_to_padata_tx(skb, TUNSTAR_PKT_PAYLOAD, peer, curr_session, priv);

    return;

err_drop:
    kfree_skb(skb);
    percpu_ref_put(&priv->pkts_ref);
    DEV_STATS_INC(dev, tx_dropped);
}

void proc_ring_peer_payload_tx(struct peer *peer, struct session *session)
{
    struct adapter_priv *priv = peer->priv;
    struct session_table *session_table = &priv->session_table;
    struct sk_buff *skb;

    local_bh_disable();

    while ((skb = ptr_ring_consume(&peer->ring_peer_payload_tx)) != NULL)
    {
        if (unlikely(percpu_ref_is_dying(&priv->pkts_ref)))
        {
            kfree_skb(skb);
            percpu_ref_put(&priv->pkts_ref);
            DEV_STATS_INC(priv->dev, tx_dropped);
            continue;
        }

        // Acquire a per-packet session reference, as submit_skb_to_padata_tx()
        // transfers ownership to padata and releases it upon packet completion or drop
        struct session *session_in_use =
            get_ready_session_by_session_in_id(session->session_in_id, session_table);

        if (unlikely(!session_in_use))
        {
            kfree_skb(skb);
            percpu_ref_put(&priv->pkts_ref);
            DEV_STATS_INC(priv->dev, tx_dropped);
            continue;
        }

        submit_skb_to_padata_tx(skb, TUNSTAR_PKT_PAYLOAD, peer, session_in_use, priv);
    }

    local_bh_enable();
}

void proc_pkt_keepalive_tx(struct sk_buff *skb, struct peer *peer, struct session *session)
{
    struct adapter_priv *priv = peer->priv;
    struct session_table *session_table = &priv->session_table;

    local_bh_disable();

    if (unlikely(!percpu_ref_tryget_live(&priv->pkts_ref)))
    {
        kfree_skb(skb);
        local_bh_enable();
        return;
    }

    // Acquire a per-packet session reference, as submit_skb_to_padata_tx()
    // transfers ownership to padata and releases it upon packet completion or drop
    struct session *session_in_use =
        get_ready_session_by_session_in_id(session->session_in_id, session_table);

    if (unlikely(!session_in_use))
    {
        kfree_skb(skb);
        percpu_ref_put(&priv->pkts_ref);
        local_bh_enable();
        return;
    }

    submit_skb_to_padata_tx(skb, TUNSTAR_PKT_KEEPALIVE, peer, session_in_use, priv);

    local_bh_enable();
}
