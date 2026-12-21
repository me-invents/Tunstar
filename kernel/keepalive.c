/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file keepalive.c
 * @brief Keepalive management
 */

#include "keepalive.h"

#include <linux/atomic.h>
#include <linux/container_of.h>
#include <linux/gfp.h>
#include <linux/ip.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/skbuff.h>
#include <linux/types.h>
#include <linux/udp.h>

#include "flow_tx.h"
#include "peer.h"
#include "protocol.h"
#include "session.h"

/**
 * @brief Allocate and populate a keepalive skb
 * @note  Caller must hold peer->mgmt_lock
 * @param [in] session Current peer's session
 * @return Allocated and populated skb - on success, NULL - on allocation failure
 */
static struct sk_buff *build_keepalive_skb(const struct session *curr_session)
{
    unsigned int headroom = LL_MAX_HEADER +
                            sizeof(struct iphdr) +
                            sizeof(struct udphdr) +
                            sizeof(struct pkt_tun_hdr);

    unsigned int keepalive_len = sizeof(struct pkt_hs_rep);

    struct sk_buff *skb = alloc_skb(headroom + keepalive_len, GFP_KERNEL);

    if (!skb)
    {
        pr_err_ratelimited("Tunstar: failed to allocate socket buffer for keepalive packet\n");
        return NULL;
    }

    // Shift the data/tail pointer, leaving space at the front for IP, UDP and protocol headers
    skb_reserve(skb, headroom);

    return skb;
}

void do_work_keepalive(struct work_struct *work)
{
    struct delayed_work *dwork = to_delayed_work(work);
    struct peer *peer = container_of(dwork, struct peer, work_keepalive);

    struct sk_buff *skb = NULL;

    mutex_lock(&peer->mgmt_lock);

    // If timer was re-armed
    if (delayed_work_pending(&peer->work_keepalive))
    {
        mutex_unlock(&peer->mgmt_lock);
        return;
    }

    // Check if there is curr_session
    struct session *curr_session =
        rcu_dereference_protected(peer->curr_session, lockdep_is_held(&peer->mgmt_lock));

    if (!curr_session)
    {
        mutex_unlock(&peer->mgmt_lock);
        return;
    }

    // Check if it is time to send keepalive
    u64 now_jiffies = get_jiffies_64();
    u64 idle_begin_jiffies = atomic64_read(&curr_session->idle_begin_jiffies);
    unsigned long keepalive_time_jiffies = idle_begin_jiffies + secs_to_jiffies(peer->keepalive);

    u64 send_delay_jiffies;

    if (now_jiffies < keepalive_time_jiffies &&
        keepalive_time_jiffies - now_jiffies > HZ)
    {
        // If it is not yet time to send a keepalive (for example, if the worker was scheduled,
        // but subsequent RX/TX packets have since updated idle_begin_jiffies), simply
        // reschedule the worker for the remaining time
        send_delay_jiffies = keepalive_time_jiffies - now_jiffies;
    }
    else
    {
        // The time has come
        skb = build_keepalive_skb(curr_session);

        if (skb)
            proc_pkt_keepalive_tx(skb, peer, curr_session);

        send_delay_jiffies = secs_to_jiffies(peer->keepalive);
    }

    queue_delayed_work(peer->wq_peer_mgmt, &peer->work_keepalive, send_delay_jiffies);

    mutex_unlock(&peer->mgmt_lock);
}

void send_keepalive_on_rekey_tx(struct session *curr_session)
{
    struct peer *peer = curr_session->peer;

    struct sk_buff *skb = build_keepalive_skb(curr_session);

    if (skb)
        proc_pkt_keepalive_tx(skb, peer, curr_session);
}
