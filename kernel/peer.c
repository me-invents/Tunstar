/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file peer.c
 * @brief Tunstar peer management implementation
 */

#include "peer.h"

#include <linux/bottom_half.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/hashtable.h>
#include <linux/jhash.h>
#include <linux/percpu-refcount.h>
#include <linux/printk.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <net/flow.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#include "adapter.h"
#include "flow_rx.h"
#include "keepalive.h"
#include "peer_table.h"
#include "session.h"

int add_peer(struct adapter_priv *priv,
             const char *st_pub_key_b64,
             const struct sockaddr_in *st_endpoint,
             u32 keepalive)
{
    if ((keepalive != 0) && (keepalive < 10 || keepalive > 60))
    {
        pr_err("Tunstar: failed to add peer: invalid keepalive idle delay value\n");
        return -EINVAL;
    }

    struct peer_table *peer_table = &priv->peer_table;

    if (peer_table->peer_count == TUNSTAR_MAX_PEERS_COUNT)
    {
        pr_err("Tunstar: failed to add peer: too many peers\n");
        return -EINVAL;
    }

    struct peer *peer = kzalloc(sizeof(*peer), GFP_KERNEL);

    if (!peer)
    {
        pr_err("Tunstar: failed to allocate peer\n");
        return -ENOMEM;
    }

    peer->index = peer_table->peer_count;
    peer->priv = priv;

    int res;

    if (decode_key_b64_to_raw(st_pub_key_b64, peer->st_pub_key) != 0)
    {
        pr_err("Tunstar: failed to add peer: invalid public key\n");
        res = -EINVAL;
        goto err_st_pub_key;
    }

    if (find_peer_by_st_pub_key(peer->st_pub_key, peer_table))
    {
        pr_err("Tunstar: failed to add peer: peer with this static public key already exists\n");
        res = -EEXIST;
        goto err_st_pub_key;
    }

    if (compute_ecdh_secret(peer->ss_secret, priv->st_priv_key, peer->st_pub_key) != 0)
    {
        pr_err("Tunstar: failed to add peer: failed to compute X25519 ECDH shared ss secret \n");
        res = -EINVAL;
        goto err_st_pub_key;
    }

    peer->st_endpoint = *st_endpoint;

    peer->act_endpoint = peer->st_endpoint;
    seqlock_init(&peer->act_endpoint_seqlock);

    res = dst_cache_init(&peer->act_endpoint_cache, GFP_KERNEL);

    if (res != 0)
    {
        pr_err("Tunstar: failed to initialize peer route cache\n");
        goto err_route_cache;
    }

    peer->keepalive = keepalive;

    peer->wq_peer_mgmt = alloc_workqueue("%s-peer-%u-wq_peer_mgmt",
                                         WQ_UNBOUND | WQ_MEM_RECLAIM | WQ_HIGHPRI,
                                         0,
                                         priv->dev->name,
                                         peer->index);

    if (!peer->wq_peer_mgmt)
    {
        pr_err("Tunstar: failed to allocate management workqueue for peer\n");
        res = -ENOMEM;
        goto err_wq_peer_mgmt;
    }

    INIT_DELAYED_WORK(&peer->work_peer_hs, do_work_peer_hs);
    INIT_WORK(&peer->work_sessions_rotate, do_work_sessions_rotate);
    INIT_DELAYED_WORK(&peer->work_keepalive, do_work_keepalive);

    mutex_init(&peer->mgmt_lock);

    res = ptr_ring_init(&peer->ring_peer_payload_rx,
                        TUNSTAR_PEER_RING_PAYLOAD_RX_SIZE,
                        GFP_KERNEL);

    if (res != 0)
    {
        pr_err("Tunstar: failed to initialize peer RX ring\n");
        goto err_ring_peer_payload_rx;
    }

    res = ptr_ring_init(&peer->ring_peer_payload_tx,
                        TUNSTAR_PEER_RING_PAYLOAD_TX_SIZE,
                        GFP_KERNEL);

    if (res != 0)
    {
        pr_err("Tunstar: failed to initialize peer TX ring\n");
        goto err_ring_peer_payload_tx;
    }

    peer->padata_shell_rx = padata_alloc_shell(priv->pinst);

    if (!peer->padata_shell_rx)
    {
        pr_err("Tunstar: failed to allocate padata RX shell for peer\n");
        res = -ENOMEM;
        goto err_padata_shell_rx;
    }

    peer->padata_shell_tx = padata_alloc_shell(priv->pinst);

    if (!peer->padata_shell_tx)
    {
        pr_err("Tunstar: failed to allocate padata TX shell for peer\n");
        res = -ENOMEM;
        goto err_padata_shell_tx;
    }

    peer->cb_cpu_rx = get_next_online_cpu();
    peer->cb_cpu_tx = get_next_online_cpu();

    netif_napi_add(priv->dev, &peer->napi, napi_poll);
    napi_enable(&peer->napi);

    u32 st_pub_key_hash = jhash(peer->st_pub_key, TUNSTAR_RAW_KEY_SIZE, 0);
    hash_add(peer_table->st_pub_key_hashes, &peer->st_pub_key_hashes_node, st_pub_key_hash);

    INIT_LIST_HEAD(&peer->peer_list_node);
    list_add_tail(&peer->peer_list_node, &peer_table->peer_list);
    ++peer_table->peer_count;

    return 0;

err_padata_shell_tx:
    padata_free_shell(peer->padata_shell_rx);

err_padata_shell_rx:
    ptr_ring_cleanup(&peer->ring_peer_payload_tx, NULL);

err_ring_peer_payload_tx:
    ptr_ring_cleanup(&peer->ring_peer_payload_rx, NULL);

err_ring_peer_payload_rx:
    destroy_workqueue(peer->wq_peer_mgmt);

err_wq_peer_mgmt:
    dst_cache_destroy(&peer->act_endpoint_cache);

err_route_cache:
err_st_pub_key:
    kfree(peer);
    return res;
}

void remove_peer(struct peer *peer, struct peer_table *peer_table)
{
    list_del(&peer->peer_list_node);
    hash_del(&peer->st_pub_key_hashes_node);

    padata_free_shell(peer->padata_shell_tx);
    padata_free_shell(peer->padata_shell_rx);
    ptr_ring_cleanup(&peer->ring_peer_payload_tx, NULL);

    napi_disable(&peer->napi);
    netif_napi_del(&peer->napi);
    ptr_ring_cleanup(&peer->ring_peer_payload_rx, NULL);

    // Not necessarily, only for debug build (empty in release build)
    mutex_destroy(&peer->mgmt_lock);

    destroy_workqueue(peer->wq_peer_mgmt);

    dst_cache_destroy(&peer->act_endpoint_cache);

    kfree(peer);
}

bool find_peer_route_and_act_endpoint(struct rtable **rt,
                                      struct sockaddr_in *act_endpoint,
                                      __be32 *saddr,
                                      struct peer *peer)
{
    struct sockaddr_in tmp_endpoint;
    struct rtable *tmp_rt;
    __be32 saddr_tmp;
    unsigned seq;

    // Read a consistent (act_endpoint, cached route) snapshot without holding the write lock
    while (true)
    {
        seq = read_seqbegin(&peer->act_endpoint_seqlock);
        tmp_endpoint = peer->act_endpoint;

        // BH must be disabled to prevent softirq preemption on per-CPU dst_cache
        local_bh_disable();
        tmp_rt = dst_cache_get_ip4(&peer->act_endpoint_cache, &saddr_tmp);
        local_bh_enable();

        if (!read_seqretry(&peer->act_endpoint_seqlock, seq))
            break;

        if (tmp_rt)
            ip_rt_put(tmp_rt);
    }

    if (!tmp_rt)
    {
        struct flowi4 fl4 = {
            .daddr = tmp_endpoint.sin_addr.s_addr,
            .saddr = 0,
            .flowi4_mark = READ_ONCE(peer->priv->socket->sk->sk_mark),
            .flowi4_proto = IPPROTO_UDP,
            .fl4_dport = tmp_endpoint.sin_port,
            .fl4_sport = peer->priv->listening_port,
        };

        tmp_rt = ip_route_output_key(dev_net(peer->priv->dev), &fl4);

        if (IS_ERR(tmp_rt))
            return false;

        saddr_tmp = fl4.saddr;

        // Re-check under the lock: ensure a concurrent endpoint update or reset
        // has not changed act_endpoint while resolving the route before caching it
        write_seqlock_bh(&peer->act_endpoint_seqlock);

        if (peer->act_endpoint.sin_addr.s_addr == tmp_endpoint.sin_addr.s_addr &&
            peer->act_endpoint.sin_port == tmp_endpoint.sin_port)
        {
            dst_cache_set_ip4(&peer->act_endpoint_cache, &tmp_rt->dst, fl4.saddr);
        }

        write_sequnlock_bh(&peer->act_endpoint_seqlock);
    }

    // Reject routing loops for both cached and freshly resolved routes
    if (unlikely(tmp_rt->dst.dev == peer->priv->dev))
    {
        pr_err("Tunstar: failed to send packet, route loop for dst=%pI4\n",
               &tmp_endpoint.sin_addr.s_addr);

        ip_rt_put(tmp_rt);

        return false;
    }

    *rt = tmp_rt;
    *act_endpoint = tmp_endpoint;
    *saddr = saddr_tmp;

    return true;
}

void drain_ring_peer_payload_tx(struct peer *peer)
{
    struct adapter_priv *priv = peer->priv;
    struct sk_buff *skb;

    while ((skb = ptr_ring_consume_bh(&peer->ring_peer_payload_tx)) != NULL)
    {
        kfree_skb(skb);

        local_bh_disable();
        percpu_ref_put(&priv->pkts_ref);
        DEV_STATS_INC(priv->dev, tx_dropped);
        local_bh_enable();
    }
}

void stop_peer_mgmt(struct peer *peer)
{
    cancel_delayed_work_sync(&peer->work_peer_hs);
    cancel_work_sync(&peer->work_sessions_rotate);
    cancel_delayed_work_sync(&peer->work_keepalive);
}

void clear_peer_sessions(struct peer *peer, struct session_table *session_table)
{
    struct session *curr_session = rcu_dereference_protected(peer->curr_session, true);
    struct session *prev_session = rcu_dereference_protected(peer->prev_session, true);
    struct session *hs_session = rcu_dereference_protected(peer->hs_cb.hs_session, true);

    if (hs_session)
    {
        RCU_INIT_POINTER(peer->hs_cb.hs_session, NULL);
        unregister_session(hs_session, session_table);
        put_session(hs_session);
    }

    write_seqlock_bh(&peer->act_endpoint_seqlock);
    RCU_INIT_POINTER(peer->curr_session, NULL);
    peer->act_endpoint = peer->st_endpoint;
    dst_cache_reset(&peer->act_endpoint_cache);
    write_sequnlock_bh(&peer->act_endpoint_seqlock);

    if (curr_session)
    {
        unregister_session(curr_session, session_table);
        put_session(curr_session);
    }

    if (prev_session)
    {
        RCU_INIT_POINTER(peer->prev_session, NULL);
        unregister_session(prev_session, session_table);
        put_session(prev_session);
    }

    peer->hs_cb.hs_state = TUNSTAR_HS_STATE_IDLE;
    peer->hs_cb.attempt_no = 0;
}
