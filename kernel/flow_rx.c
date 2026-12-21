/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file flow_rx.c
 * @brief RX packet processing flow for Tunstar
 */

#include "flow_rx.h"

#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/container_of.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/padata.h>
#include <linux/ptr_ring.h>
#include <linux/rcupdate.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <linux/workqueue.h>
#include <net/dst_cache.h>

#include "adapter.h"
#include "crypto.h"
#include "peer.h"
#include "peer_table.h"
#include "protocol.h"
#include "session.h"

static void proc_padata_parallel_rx(struct padata_priv *padata)
{
    struct padata_ctx *ctx = container_of(padata, struct padata_ctx, padata);
    struct sk_buff *skb = ctx->skb;

    // Extract packet endpoint address from the outer header and save it to context
    memset(&ctx->pkt_endpoint, 0, sizeof(ctx->pkt_endpoint));
    ctx->pkt_endpoint.sin_family = AF_INET;
    ctx->pkt_endpoint.sin_addr.s_addr = ip_hdr(skb)->saddr;
    ctx->pkt_endpoint.sin_port = udp_hdr(skb)->source;

    if (skb_linearize(skb) != 0)
    {
        padata->info = -ENOMEM;
        goto do_serial;
    }

    struct pkt_tun_hdr *pkt_tun_hdr = (struct pkt_tun_hdr *)skb->data;

    // Safely pull the Tunstar protocol header
    if (!pskb_pull(skb, sizeof(struct pkt_tun_hdr)))
    {
        padata->info = -EINVAL;
        goto do_serial;
    }

    // Decrypt packet
    u64 nonce8;
    memcpy(&nonce8, &pkt_tun_hdr->nonce8, sizeof(nonce8));

    int res = decrypt_pkt_tun(pkt_tun_hdr->auth_tag,
                              (const u8 *)pkt_tun_hdr, sizeof(struct pkt_tun_hdr) - TUNSTAR_AUTH_TAG_SIZE,
                              skb->data, skb->len,
                              nonce8,
                              ctx->session->key_auth_rx,
                              ctx->session->key_enc_rx);

    if (res != 0)
    {
        padata->info = -EINVAL;
        goto do_serial;
    }

    // Check the type of tunnel packet
    if (skb->len != 0)
    {
       ctx->pkt_tun_type = TUNSTAR_PKT_PAYLOAD;
    }
    else
    {
       ctx->pkt_tun_type = TUNSTAR_PKT_KEEPALIVE;
       padata->info = 0;
       goto do_serial;
    }

    // Reset packet headers to point to the inner IP packet
    // (after this ip_hdr points to the header points to the encapsulated IP packet)
    skb_reset_network_header(skb);
    skb_reset_transport_header(skb);

    if (unlikely(skb->len < sizeof(struct iphdr)))
    {
        padata->info = -EINVAL;
        goto do_serial;
    }

    // Currently only IPv4 is supported
    if (ip_hdr(skb)->version != 4)
    {
        padata->info = -EINVAL;
        goto do_serial;
    }

    struct peer *peer = ctx->session->peer;
    struct peer_table *peer_table = &peer->priv->peer_table;

    // Check the source address
    __be32 src_ip;
    memcpy(&src_ip, &ip_hdr(skb)->saddr, sizeof(src_ip));

    if (unlikely(peer != find_peer_by_ip(src_ip, peer_table)))
    {
        padata->info = -EACCES;
        goto do_serial;
    }

    u16 ip_len;
    memcpy(&ip_len, &ip_hdr(skb)->tot_len, sizeof(ip_len));
    ip_len = ntohs(ip_len);

    if (unlikely(ip_len < sizeof(struct iphdr) || ip_len > skb->len))
    {
        padata->info = -EINVAL;
        goto do_serial;
    }

    __skb_trim(skb, ip_len);

    padata->info = 0;

do_serial:
    padata_do_serial(padata);
}

/**
 * @brief Check and update peer's active endpoint from an incoming tunnel packet if newer
 * @param [in, out] peer Peer
 * @param [in] pkt_endpoint Source IPv4 address and UDP port of the tunnel packet
 * @param [in] skb Socket buffer containing packet arrival timestamp in skb->cb
 */
static void check_and_update_act_endpoint_on_pkt_tun_rx(struct peer *peer,
                                                        const struct sockaddr_in *pkt_endpoint,
                                                        const struct sk_buff *skb)
{
    struct sockaddr_in curr_act_endpoint;
    u64 curr_act_endpoint_time;
    unsigned seq;

    u64 pkt_time = *(u64 *)skb->cb;

    // Fast lockless check to avoid taking the write lock on every packet
    do
    {
        seq = read_seqbegin(&peer->act_endpoint_seqlock);
        curr_act_endpoint = peer->act_endpoint;
        curr_act_endpoint_time = peer->act_endpoint_time;
    } while (read_seqretry(&peer->act_endpoint_seqlock, seq));

    if (unlikely((curr_act_endpoint.sin_addr.s_addr != pkt_endpoint->sin_addr.s_addr ||
                  curr_act_endpoint.sin_port != pkt_endpoint->sin_port) &&
                 pkt_time > curr_act_endpoint_time))
    {
        // Re-check under the lock: ensure a concurrent handshake teardown
        // (drop_hs) has not cleared the active session and reset the endpoint
        // back to static, the packet is still newer, and the endpoint differs
        write_seqlock_bh(&peer->act_endpoint_seqlock);

        if (rcu_access_pointer(peer->curr_session) != NULL &&
            (peer->act_endpoint.sin_addr.s_addr != pkt_endpoint->sin_addr.s_addr ||
             peer->act_endpoint.sin_port != pkt_endpoint->sin_port) &&
            pkt_time > peer->act_endpoint_time)
        {
            peer->act_endpoint.sin_addr.s_addr = pkt_endpoint->sin_addr.s_addr;
            peer->act_endpoint.sin_port = pkt_endpoint->sin_port;
            peer->act_endpoint_time = pkt_time;
            dst_cache_reset(&peer->act_endpoint_cache);
        }

        write_sequnlock_bh(&peer->act_endpoint_seqlock);
    }
}

static void proc_padata_serial_rx(struct padata_priv *padata)
{
    // Read pointers and values before calling kmem_cache_free
    struct padata_ctx *ctx = container_of(padata, struct padata_ctx, padata);
    struct sk_buff *skb = ctx->skb;
    struct adapter_priv *priv = ctx->priv;
    struct session *session = ctx->session;
    u64 in_nonce8 = ctx->nonce8;
    struct sockaddr_in pkt_endpoint = ctx->pkt_endpoint;
    enum pkt_tun_type pkt_tun_type = ctx->pkt_tun_type;
    int status = padata->info;

    kmem_cache_free(priv->padata_ctx_cache, ctx);

    if (unlikely(status != 0))
        goto err_drop;

    bool is_newest_nonce = (in_nonce8 > session->nonce_filter.in_nonce8_max);

    // Final anti-replay check and filter update
    // (incoming packets are processed strictly in order here)
    if (!check_and_update_nonce_filter(in_nonce8, &session->nonce_filter))
        goto err_drop;

    struct peer *peer = session->peer;

    // Update peer's active endpoint if the packet has a newer nonce,
    // an active session still exists, and the source address/port changed
    if (is_newest_nonce)
        check_and_update_act_endpoint_on_pkt_tun_rx(peer, &pkt_endpoint, skb);

    // The packet confirms the inbound hs_session - mark it as confirmed and schedule
    // session rotation (the flag prevents the worker from accidentally promoting a new
    // unconfirmed session if another handshake request arrives before acquiring the mutex).
    // Packets already holding a reference to the old session pointer will complete safely.
    if (unlikely(session == rcu_access_pointer(peer->hs_cb.hs_session)))
    {
        if (!READ_ONCE(session->is_confirmed))
        {
            WRITE_ONCE(session->is_confirmed, true);
            queue_work(peer->wq_peer_mgmt, &peer->work_sessions_rotate);
        }
    }

    switch (pkt_tun_type)
    {
    case TUNSTAR_PKT_PAYLOAD:
    {
        // Prepare skb for the L3 Tunstar adapter
        memset(skb->cb, 0, sizeof(skb->cb));
        skb->dev = priv->dev;
        skb->protocol = htons(ETH_P_IP);
        skb->ip_summed = CHECKSUM_UNNECESSARY;
        skb_reset_mac_header(skb);

        // Enqueue the packet into the peer's ring (safe against transient multi-producer during CPU hotplug)
        if (unlikely(ptr_ring_produce(&peer->ring_peer_payload_rx, skb) != 0))
            goto err_drop;

        // Schedule NAPI on the current CPU (the same cb_cpu_rx where serial runs)
        napi_schedule(&peer->napi);

        break;
    }

    case TUNSTAR_PKT_KEEPALIVE:
    {
        consume_skb(skb);
        percpu_ref_put(&priv->pkts_ref);

        break;
    }
    }

    // Update at most once per second to avoid cache-line bouncing under high load
    u64 now = get_jiffies_64();
    u64 last = atomic64_read(&session->idle_begin_jiffies);

    if (time_after64(now, last + HZ))
        atomic64_set(&session->idle_begin_jiffies, now);

    put_session(session);

    return;

err_drop:
    put_session(session);
    kfree_skb(skb);
    percpu_ref_put(&priv->pkts_ref);
    DEV_STATS_INC(priv->dev, rx_dropped);
}

int napi_poll(struct napi_struct *napi, int budget)
{
    struct peer *peer = container_of(napi, struct peer, napi);
    struct sk_buff *skb;
    int work_done = 0;

    while (work_done < budget && (skb = __ptr_ring_consume(&peer->ring_peer_payload_rx)))
    {
        percpu_ref_put(&peer->priv->pkts_ref);

        // Update RX statistics
        dev_sw_netstats_rx_add(skb->dev, skb->len);

        netif_receive_skb(skb);
        ++work_done;
    }

    if (work_done < budget)
    {
        napi_complete_done(napi, work_done);

        if (!__ptr_ring_empty(&peer->ring_peer_payload_rx) && napi_schedule_prep(napi))
            __napi_schedule(napi);
    }

    return work_done;
}

int udp_encap_rcv(struct sock *sk, struct sk_buff *skb)
{
    struct adapter_priv *priv = rcu_dereference_sk_user_data(sk);

    if (unlikely(!priv))
    {
        kfree_skb(skb);
        return 0;
    }

    // Check whether the adapter is in the process of stopping
    // (i.e., whether a packet can be submitted to the RX pipeline)
    if (unlikely(!percpu_ref_tryget_live(&priv->pkts_ref)))
    {
        kfree_skb(skb);
        DEV_STATS_INC(priv->dev, rx_dropped);
        return 0;
    }

    // Detach skb from the socket, flush routes, and clear conntrack
    skb_scrub_packet(skb, true);
    skb_orphan(skb);

    // Record arrival timestamp in skb->cb right after scrubbing
    // (important for updating the peer endpoint)
    *(u64 *)skb->cb = ktime_get_boottime_ns();

    // In udp_encap_rcv, the skb->data pointer points to the beginning of struct udphdr
    // Check that the UDP header is present and there is enough space in the buffer
    if (unlikely(!skb_transport_header_was_set(skb) ||
                 skb_transport_header(skb) != skb->data ||
                 !pskb_may_pull(skb, sizeof(struct udphdr))))
    {
        goto err_drop;
    }

    // Shift skb->data past the outer UDP header, directly to the beginning of the payload
    __skb_pull(skb, sizeof(struct udphdr));

    // Ensure the payload contains at least 4 bytes for the packet type
    if (skb->len < sizeof(u32))
        goto err_drop;

    u32 pkt_type_buf;
    u32 *pkt_type_ptr = skb_header_pointer(skb, 0, sizeof(pkt_type_buf), &pkt_type_buf);

    if (!pkt_type_ptr)
        goto err_drop;

    u32 pkt_type;
    memcpy(&pkt_type, pkt_type_ptr, sizeof(pkt_type));

    switch (pkt_type)
    {
    case TUNSTAR_PKT_TUN:
    {
        // Read the entire tunnel packet header in a single skb_header_pointer call
        // to extract both session_id and nonce8 without traversing the skb twice
        struct pkt_tun_hdr pkt_tun_hdr_buf;

        struct pkt_tun_hdr *pkt_tun_hdr =
            skb_header_pointer(skb, 0, sizeof(pkt_tun_hdr_buf), &pkt_tun_hdr_buf);

        if (!pkt_tun_hdr)
            goto err_drop;

        u64 session_in_id;
        memcpy(&session_in_id, &pkt_tun_hdr->session_id, sizeof(session_in_id));

        struct session_table *session_table = &priv->session_table;
        struct session *session = get_ready_session_by_session_in_id(session_in_id, session_table);

        if (!session)
            goto err_drop;

        // If a session exists, its peer is guaranteed to exist
        struct peer *peer = session->peer;

        u64 in_nonce8;
        memcpy(&in_nonce8, &pkt_tun_hdr->nonce8, sizeof(in_nonce8));

        // Preliminary anti-replay check using the nonce
        if (!precheck_nonce_filter(in_nonce8, &session->nonce_filter))
        {
            put_session(session);
            goto err_drop;
        }

        // Allocate context from the device's slab cache
        struct padata_ctx *ctx = kmem_cache_alloc(priv->padata_ctx_cache, GFP_ATOMIC);

        if (!ctx)
        {
            put_session(session);
            goto err_drop;
        }

        memset(&ctx->padata, 0, sizeof(ctx->padata));
        ctx->padata.parallel = proc_padata_parallel_rx;
        ctx->padata.serial = proc_padata_serial_rx;
        ctx->priv = priv;
        ctx->skb = skb;
        ctx->session = session;
        ctx->nonce8 = in_nonce8;

        // Re-select an online CPU if the assigned one went offline via CPU hotplug
        int cb_cpu = READ_ONCE(peer->cb_cpu_rx);

        if (unlikely(!cpu_online(cb_cpu)))
        {
            cb_cpu = get_next_online_cpu();
            WRITE_ONCE(peer->cb_cpu_rx, cb_cpu);
        }

        if (padata_do_parallel(peer->padata_shell_rx, &ctx->padata, &cb_cpu) != 0)
        {
            put_session(session);
            kmem_cache_free(priv->padata_ctx_cache, ctx);
            goto err_drop;
        }

        break;
    }

    case TUNSTAR_PKT_HS_REQ:
    case TUNSTAR_PKT_HS_REP:
    {
        // Enqueue the packet into the adapter's RX handshake ring; if full, drop the packet
        if (unlikely(ptr_ring_produce(&priv->ring_adapter_hs_rx, skb) != 0))
            goto err_drop;

        queue_work(priv->wq_adapter_mgmt, &priv->work_adapter_hs);

        break;
    }

    default:
    {
        goto err_drop;
    }
    }

    return 0;

err_drop:
    kfree_skb(skb);
    percpu_ref_put(&priv->pkts_ref);
    DEV_STATS_INC(priv->dev, rx_dropped);

    return 0;
}
