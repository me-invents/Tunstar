/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file handshake.c
 * @brief Handshake state definitions and workers
 */

#include "handshake.h"

#include <linux/bug.h>
#include <linux/compiler.h>
#include <linux/container_of.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/jiffies.h>
#include <linux/lockdep.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/printk.h>
#include <linux/ptr_ring.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/seqlock.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/time64.h>
#include <linux/timekeeping.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <net/dst_cache.h>
#include <net/route.h>
#include <net/udp_tunnel.h>

#include "adapter.h"
#include "compat.h"
#include "flow_tx.h"
#include "keepalive.h"
#include "peer.h"
#include "peer_table.h"
#include "protocol.h"
#include "session.h"

/**
 * @brief Generate a 12-byte big-endian TAI64N timestamp
 * @param [out] tai64n Output buffer for the timestamp (must be at least 12 bytes)
 */
static void get_tai64n(u8 *tai64n)
{
    struct timespec64 ts;
    ktime_get_real_ts64(&ts);

    // 0x400000000000000aULL = 2^62 + 10 (Unix era 1970-01-01 in TAI64 scale).
    __be64 secs = cpu_to_be64(0x400000000000000aULL + ts.tv_sec);

    // Nanoseconds are truncated to ~1 ms precision to prevent timer fingerprinting
    __be32 nsecs = cpu_to_be32((u32)ts.tv_nsec & 0xfff00000U);

    memcpy(tai64n, &secs, sizeof(secs));
    memcpy(tai64n + sizeof(secs), &nsecs, sizeof(nsecs));
}

/**
 * @brief Check and update peer's active endpoint from a handshake packet if newer
 * @param [in, out] peer Peer
 * @param [in] pkt_endpoint Source IPv4 address and UDP port of the handshake packet
 * @param [in] pkt_time Packet arrival timestamp extracted from skb->cb
 */
static void check_and_update_act_endpoint_on_pkt_hs_rx(struct peer *peer,
                                                       const struct sockaddr_in *pkt_endpoint,
                                                       u64 pkt_time)
{
    struct sockaddr_in curr_act_endpoint;
    u64 curr_act_endpoint_time;
    unsigned seq;

    // Fast lockless check to avoid taking the write lock if nothing changed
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
        // Re-check under the seqlock: ensure the packet is still newer and endpoint differs
        write_seqlock_bh(&peer->act_endpoint_seqlock);

        if ((peer->act_endpoint.sin_addr.s_addr != pkt_endpoint->sin_addr.s_addr ||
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

/**
 * @brief Resolve peer route and transmit a prepared handshake request/reply skb
 * @param [in, out] peer Peer
 * @param [in, out] skb Socket buffer to transmit
 * @return true - on success, false - otherwise
 */
static bool send_pkt_hs(struct peer *peer, struct sk_buff *skb)
{
    struct adapter_priv *priv = peer->priv;
    struct rtable *rt;
    struct sockaddr_in act_endpoint;
    __be32 saddr;

    if (!find_peer_route_and_act_endpoint(&rt, &act_endpoint, &saddr, peer))
        return false;

    // Disable automatic stats accounting in iptunnel_xmit()
    skb->dev = NULL;

    COMPAT_UDP_TUNNEL_XMIT_SKB(rt,
                               priv->socket->sk,
                               skb,
                               saddr,
                               act_endpoint.sin_addr.s_addr,
                               0,
                               ip4_dst_hoplimit(&rt->dst),
                               0,
                               priv->listening_port,
                               act_endpoint.sin_port,
                               false,
                               false,
                               0);

    return true;
}

/**
 * @brief Allocate and populate a handshake request skb from handshake control block
 * @note  Caller must hold peer->mgmt_lock
 * @param [in] peer Peer
 * @param [in] key_hs_req_auth Handshake request authentication tag key
 * @param [in] key_hs_req_enc Handshake request encryption key
 * @return Allocated and populated skb - on success, NULL - on allocation failure
 */
static struct sk_buff *build_skb_hs_req(struct peer *peer,
                                        const u8 *key_hs_req_auth,
                                        const u8 *key_hs_req_enc)
{
    unsigned int headroom = LL_MAX_HEADER + sizeof(struct iphdr) + sizeof(struct udphdr);
    unsigned int hs_req_len = sizeof(struct pkt_hs_req);

    struct sk_buff *skb = alloc_skb(headroom + hs_req_len, GFP_KERNEL);

    if (!skb)
    {
        pr_err("Tunstar: failed to allocate socket buffer for handshake request\n");
        return NULL;
    }

    skb_reserve(skb, headroom);

    struct session *hs_session =
        rcu_dereference_protected(peer->hs_cb.hs_session, lockdep_is_held(&peer->mgmt_lock));

    struct adapter_priv *priv = peer->priv;

    struct pkt_hs_req *pkt_hs_req = skb_put(skb, hs_req_len);

    u32 pkt_type = TUNSTAR_PKT_HS_REQ;
    memcpy(&pkt_hs_req->pkt_type, &pkt_type, sizeof(pkt_hs_req->pkt_type));
    memcpy(&pkt_hs_req->session_id_req, &hs_session->session_in_id, sizeof(pkt_hs_req->session_id_req));
    memcpy(pkt_hs_req->eph_pub_key, hs_session->eph_pub_key, TUNSTAR_RAW_KEY_SIZE);
    memcpy(pkt_hs_req->st_pub_key_enc, priv->st_pub_key, TUNSTAR_RAW_KEY_SIZE);
    get_tai64n(pkt_hs_req->tai64n_enc);

    // First - authenticate
    compute_hs_auth_tag(pkt_hs_req->auth_tag,
                        (const u8 *)pkt_hs_req,
                        sizeof(*pkt_hs_req) - TUNSTAR_AUTH_TAG_SIZE,
                        key_hs_req_auth);

    // Then - encrypt
    crypt_hs_chacha20(pkt_hs_req->st_pub_key_enc,
                      sizeof(pkt_hs_req->st_pub_key_enc) + sizeof(pkt_hs_req->tai64n_enc),
                      key_hs_req_enc);

    return skb;
}

/**
 * @brief Allocate and populate a handshake reply skb from handshake control block
 * @note  Caller must hold peer->mgmt_lock
 * @param [in] hs_session Handshake session
 * @param [in] key_hs_rep_auth Handshake reply authentication tag key
 * @param [in] key_hs_rep_enc Handshake reply encryption key
 * @return Allocated and populated skb - on success, NULL - on allocation failure
 */
static struct sk_buff *build_skb_hs_rep(const struct session *hs_session,
                                        const u8 *key_hs_rep_auth,
                                        const u8 *key_hs_rep_enc)
{
    unsigned int headroom = LL_MAX_HEADER + sizeof(struct iphdr) + sizeof(struct udphdr);
    unsigned int hs_rep_len = sizeof(struct pkt_hs_rep);

    struct sk_buff *skb = alloc_skb(headroom + hs_rep_len, GFP_KERNEL);

    if (!skb)
    {
        pr_err("Tunstar: failed to allocate socket buffer for handshake reply\n");
        return NULL;
    }

    skb_reserve(skb, headroom);

    struct pkt_hs_rep *pkt_hs_rep = skb_put(skb, hs_rep_len);

    u32 pkt_type = TUNSTAR_PKT_HS_REP;
    memcpy(&pkt_hs_rep->pkt_type, &pkt_type, sizeof(pkt_hs_rep->pkt_type));
    memcpy(&pkt_hs_rep->session_id_rep, &hs_session->session_in_id, sizeof(pkt_hs_rep->session_id_rep));
    memcpy(&pkt_hs_rep->session_id_req, &hs_session->session_out_id, sizeof(pkt_hs_rep->session_id_req));
    memcpy(pkt_hs_rep->eph_pub_key, hs_session->eph_pub_key, TUNSTAR_RAW_KEY_SIZE);
    get_tai64n(pkt_hs_rep->tai64n_enc);

    // First - authenticate
    compute_hs_auth_tag(pkt_hs_rep->auth_tag,
                        (const u8 *)pkt_hs_rep,
                        sizeof(*pkt_hs_rep) - TUNSTAR_AUTH_TAG_SIZE,
                        key_hs_rep_auth);

    // Then - encrypt
    crypt_hs_chacha20(pkt_hs_rep->tai64n_enc, sizeof(pkt_hs_rep->tai64n_enc), key_hs_rep_enc);

    return skb;
}

/**
 * @brief Tear down a failed handshake, reset session state to IDLE, and drain pending TX queue if needed
 * @note  Caller must hold peer->mgmt_lock. If no active session existed, this function
 *        synchronizes RCU and drains the pending TX packet ring.
 * @param [in, out] peer Peer
 */
static void drop_hs(struct peer *peer)
{
    struct session_table *session_table = &peer->priv->session_table;

    bool had_curr_session =
        (rcu_dereference_protected(peer->curr_session, lockdep_is_held(&peer->mgmt_lock)) != NULL);

    clear_peer_sessions(peer, session_table);

    // No need to drain ring_peer_data_tx: concurrent TX threads seeing NULL sessions
    // will enqueue packets and trigger a fresh handshake cycle
    if (had_curr_session)
        return;

    // Wait for concurrent TX softirq threads that saw the old hs_session != NULL
    // to finish enqueuing packets into ring_peer_data_tx before draining
    synchronize_rcu();

    drain_ring_peer_payload_tx(peer);
}

/**
 * @brief Rotate sessions upon handshake completion (hs_session -> curr_session -> prev_session)
 * @note  Caller must hold peer->mgmt_lock. Tears down any existing prev_session,
 *        shifts curr_session to prev_session, promotes hs_session to curr_session,
 *        clears the pending handshake pointer, and arms the keepalive timer if enabled.
 * @param [in, out] peer Peer
 */
static void rotate_sessions(struct peer *peer)
{
    struct adapter_priv *priv = peer->priv;
    struct hs_cb *hs_cb = &peer->hs_cb;

    struct session *hs_session =
        rcu_dereference_protected(hs_cb->hs_session, lockdep_is_held(&peer->mgmt_lock));

    struct session *curr_session =
        rcu_dereference_protected(peer->curr_session, lockdep_is_held(&peer->mgmt_lock));

    struct session *prev_session =
        rcu_dereference_protected(peer->prev_session, lockdep_is_held(&peer->mgmt_lock));

    struct session_table *session_table = &priv->session_table;

    if (prev_session)
    {
        RCU_INIT_POINTER(peer->prev_session, NULL);
        unregister_session(prev_session, session_table);
        put_session(prev_session);
    }

    // Shift current -> previous -> handshake -> current without leaving a NULL gap for RCU readers
    rcu_assign_pointer(peer->prev_session, curr_session);
    rcu_assign_pointer(peer->curr_session, hs_session);
    RCU_INIT_POINTER(hs_cb->hs_session, NULL);

    // Arm or reset the keepalive timer for the newly activated session
    if (peer->keepalive != 0)
    {
        mod_delayed_work(peer->wq_peer_mgmt,
                         &peer->work_keepalive,
                         secs_to_jiffies(peer->keepalive));
    }
}

/**
 * @brief Process an incoming handshake request packet
 * @param [in] req_skb Socket buffer containing the linearized handshake request payload
 * @param [in] pkt_endpoint IPv4 address and UDP port of the incoming packet
 * @param [in] pkt_time Packet arrival timestamp extracted from skb->cb
 * @param [in] priv Adapter private data
 */
static int handle_hs_req_rx(struct sk_buff *req_skb,
                             struct sockaddr_in *pkt_endpoint,
                             u64 pkt_time,
                             struct adapter_priv *priv)
{
    if (unlikely(req_skb->len != sizeof(struct pkt_hs_req)))
        return -1;

    struct pkt_hs_req *pkt_hs_req = (struct pkt_hs_req *)req_skb->data;

    u8 es_secret[TUNSTAR_RAW_SECRET_SIZE];

    if (compute_ecdh_secret(es_secret, priv->st_priv_key, pkt_hs_req->eph_pub_key) != 0)
        return -1;

    u8 key_hs_req_enc[TUNSTAR_RAW_KEY_SIZE];
    derive_kdf_key(key_hs_req_enc, TUNSTAR_KEY_HS_REQ_ENC, es_secret, NULL, NULL);

    crypt_hs_chacha20(pkt_hs_req->st_pub_key_enc,
                      sizeof(pkt_hs_req->st_pub_key_enc) + sizeof(pkt_hs_req->tai64n_enc),
                      key_hs_req_enc);

    memzero_32bytes_raw(key_hs_req_enc);

    // Lookup peer by its static public key
    struct peer_table *peer_table = &priv->peer_table;
    struct peer *peer = find_peer_by_st_pub_key(pkt_hs_req->st_pub_key_enc, peer_table);

    if (!peer)
    {
        memzero_32bytes_raw(es_secret);
        return -1;
    }

    u8 key_hs_req_auth[TUNSTAR_RAW_KEY_SIZE];
    derive_kdf_key(key_hs_req_auth, TUNSTAR_KEY_HS_REQ_AUTH, es_secret, peer->ss_secret, NULL);

    if (verify_hs_auth_tag(pkt_hs_req->auth_tag,
                           (const u8 *)pkt_hs_req,
                           sizeof(*pkt_hs_req) - TUNSTAR_AUTH_TAG_SIZE,
                           key_hs_req_auth) != 0)
    {
        memzero_32bytes_raw(key_hs_req_auth);
        memzero_32bytes_raw(es_secret);
        return -1;
    }

    memzero_32bytes_raw(key_hs_req_auth);

    mutex_lock(&peer->mgmt_lock);

    // Drop packet if its timestamp is less than or equal to the last accepted one
    if (memcmp(pkt_hs_req->tai64n_enc, peer->last_tai64n, sizeof(peer->last_tai64n)) <= 0)
    {
        memzero_32bytes_raw(es_secret);
        mutex_unlock(&peer->mgmt_lock);
        return -1;
    }

    // Packet is valid and authentic (update timestamp and endpoint if needed)
    memcpy(peer->last_tai64n, pkt_hs_req->tai64n_enc, sizeof(peer->last_tai64n));
    check_and_update_act_endpoint_on_pkt_hs_rx(peer, pkt_endpoint, pkt_time);

    struct hs_cb *hs_cb = &peer->hs_cb;

    // If an outbound handshake is already in progress, keep the initiative
    // and drop the concurrent incoming request
    // (jitter after the final attempt resolves collisions)
    if (hs_cb->hs_state == TUNSTAR_HS_STATE_REQ_SENT)
    {
        memzero_32bytes_raw(es_secret);
        mutex_unlock(&peer->mgmt_lock);
        return -1;
    }

    // If a previous inbound handshake session exists (peer missed our reply and sent
    // a new request), tear it down instead of overwriting keys in-place to avoid
    // data races with concurrent padata RX decryption on that session_id
    struct session *old_hs_session =
        rcu_dereference_protected(hs_cb->hs_session, lockdep_is_held(&peer->mgmt_lock));

    if (old_hs_session)
    {
        RCU_INIT_POINTER(hs_cb->hs_session, NULL);
        unregister_session(old_hs_session, &priv->session_table);
        put_session(old_hs_session);
    }

    // Always allocate a clean inbound handshake session for the new request
    struct session *hs_session = create_session(peer, &priv->session_table);

    if (!hs_session)
    {
        memzero_32bytes_raw(es_secret);
        drop_hs(peer);
        mutex_unlock(&peer->mgmt_lock);
        return -1;
    }

    hs_session->is_initiator = false;
    memcpy(&hs_session->session_out_id, &pkt_hs_req->session_id_req, sizeof(hs_session->session_out_id));

    u8 ee_secret[TUNSTAR_RAW_SECRET_SIZE];

    if (generate_eph_key_pair(hs_session->eph_priv_key, hs_session->eph_pub_key) != 0 ||
        compute_ecdh_secret(ee_secret, hs_session->eph_priv_key, pkt_hs_req->eph_pub_key) != 0)
    {
        memzero_32bytes_raw(es_secret);
        memzero_32bytes_raw(hs_session->eph_priv_key);
        memzero_32bytes_raw(hs_session->eph_pub_key);

        unregister_session(hs_session, &priv->session_table);
        put_session(hs_session);

        drop_hs(peer);

        mutex_unlock(&peer->mgmt_lock);

        return -1;
    }

    u8 key_hs_rep_auth[TUNSTAR_RAW_KEY_SIZE];
    derive_kdf_key(key_hs_rep_auth, TUNSTAR_KEY_HS_REP_AUTH, es_secret, peer->ss_secret, ee_secret);

    u8 key_hs_rep_enc[TUNSTAR_RAW_KEY_SIZE];
    derive_kdf_key(key_hs_rep_enc, TUNSTAR_KEY_HS_REP_ENC, es_secret, peer->ss_secret, ee_secret);

    derive_kdf_key(hs_session->key_auth_rx, TUNSTAR_KEY_TUN_INITIATOR_AUTH, es_secret, peer->ss_secret, ee_secret);
    derive_kdf_key(hs_session->key_enc_rx, TUNSTAR_KEY_TUN_INITIATOR_ENC, es_secret, peer->ss_secret, ee_secret);

    derive_kdf_key(hs_session->key_auth_tx, TUNSTAR_KEY_TUN_RESPONDER_AUTH, es_secret, peer->ss_secret, ee_secret);
    derive_kdf_key(hs_session->key_enc_tx, TUNSTAR_KEY_TUN_RESPONDER_ENC, es_secret, peer->ss_secret, ee_secret);

    memzero_32bytes_raw(ee_secret);
    memzero_32bytes_raw(es_secret);

    hs_cb->attempt_no = 0;
    hs_cb->hs_state = TUNSTAR_HS_STATE_REP_SENT;
    rcu_assign_pointer(hs_cb->hs_session, hs_session);

    atomic_set_release(&hs_session->is_ready, 1);

    struct sk_buff *rep_skb = build_skb_hs_rep(hs_session, key_hs_rep_auth, key_hs_rep_enc);

    memzero_32bytes_raw(hs_session->eph_priv_key);
    memzero_32bytes_raw(hs_session->eph_pub_key);
    memzero_32bytes_raw(key_hs_rep_auth);
    memzero_32bytes_raw(key_hs_rep_enc);

    // Arm (or re-arm) watchdog timer to await peer-initiated rekey.
    // Skip a separate short timer for the first valid packet: if the initiator
    // stays silent, hs_session would expire before the initiator triggers a rekey,
    // causing late packets to be dropped (a new request recreates hs_session anyway).
    mod_delayed_work(peer->wq_peer_mgmt,
                     &peer->work_peer_hs,
                     msecs_to_jiffies(TUNSTAR_SESSION_DURATION + TUNSTAR_HS_TOTAL_TIMEOUT));

    mutex_unlock(&peer->mgmt_lock);

    if (rep_skb && !send_pkt_hs(peer, rep_skb))
        kfree_skb(rep_skb);

    return 0;
}

/**
 * @brief Process an incoming handshake reply packet and activate the negotiated session
 * @param [in] skb Socket buffer containing the linearized handshake reply payload
 * @param [in] pkt_endpoint Source IPv4 address and UDP port of the incoming packet
 * @param [in] pkt_time Packet arrival timestamp extracted from skb->cb
 * @param [in] priv Adapter private data
 */
static int handle_hs_rep_rx(struct sk_buff *skb,
                            struct sockaddr_in *pkt_endpoint,
                            u64 pkt_time,
                            struct adapter_priv *priv)
{
    if (unlikely(skb->len != sizeof(struct pkt_hs_rep)))
        return -1;

    struct pkt_hs_rep *pkt_hs_rep = (struct pkt_hs_rep *)skb->data;

    struct session_table *session_table = &priv->session_table;

    u64 session_in_id;
    memcpy(&session_in_id, &pkt_hs_rep->session_id_req, sizeof(session_in_id));

    // Look up session by session_id_req (returns session with incremented refcount)
    struct session *corresp_hs_session = get_session_by_session_in_id(session_in_id, session_table);

    if (!corresp_hs_session)
        return -1;

    struct peer *peer = corresp_hs_session->peer;

    mutex_lock(&peer->mgmt_lock);

    struct hs_cb *hs_cb = &peer->hs_cb;

    struct session *hs_session =
        rcu_dereference_protected(hs_cb->hs_session, lockdep_is_held(&peer->mgmt_lock));

    // Ensure nothing changed while waiting on the mutex
    if (hs_session != corresp_hs_session)
    {
        mutex_unlock(&peer->mgmt_lock);
        put_session(corresp_hs_session);
        return -1;
    }

    put_session(corresp_hs_session);

    u8 ee_secret[TUNSTAR_RAW_SECRET_SIZE];

    if (compute_ecdh_secret(ee_secret, hs_session->eph_priv_key, pkt_hs_rep->eph_pub_key) != 0)
    {
        mutex_unlock(&peer->mgmt_lock);
        return -1;
    }

    u8 key_hs_rep_enc[TUNSTAR_RAW_KEY_SIZE];
    derive_kdf_key(key_hs_rep_enc, TUNSTAR_KEY_HS_REP_ENC, hs_session->es_secret, peer->ss_secret, ee_secret);

    crypt_hs_chacha20(pkt_hs_rep->tai64n_enc, sizeof(pkt_hs_rep->tai64n_enc), key_hs_rep_enc);

    memzero_32bytes_raw(key_hs_rep_enc);

    u8 key_hs_rep_auth[TUNSTAR_RAW_KEY_SIZE];
    derive_kdf_key(key_hs_rep_auth, TUNSTAR_KEY_HS_REP_AUTH, hs_session->es_secret, peer->ss_secret, ee_secret);

    int res = verify_hs_auth_tag(pkt_hs_rep->auth_tag,
                                 (const u8 *)pkt_hs_rep,
                                 sizeof(*pkt_hs_rep) - TUNSTAR_AUTH_TAG_SIZE,
                                 key_hs_rep_auth);

    memzero_32bytes_raw(key_hs_rep_auth);

    if (res != 0)
    {
        memzero_32bytes_raw(ee_secret);
        mutex_unlock(&peer->mgmt_lock);
        return -1;
    }

    // Drop packet if its timestamp is less than or equal to the last accepted one
    if (memcmp(pkt_hs_rep->tai64n_enc, peer->last_tai64n, sizeof(peer->last_tai64n)) <= 0)
    {
        memzero_32bytes_raw(ee_secret);
        mutex_unlock(&peer->mgmt_lock);
        return -1;
    }

    memcpy(peer->last_tai64n, pkt_hs_rep->tai64n_enc, sizeof(peer->last_tai64n));
    check_and_update_act_endpoint_on_pkt_hs_rx(peer, pkt_endpoint, pkt_time);

    memcpy(&hs_session->session_out_id, &pkt_hs_rep->session_id_rep, sizeof(hs_session->session_out_id));

    derive_kdf_key(hs_session->key_auth_rx, TUNSTAR_KEY_TUN_RESPONDER_AUTH,
                   hs_session->es_secret, peer->ss_secret, ee_secret);

    derive_kdf_key(hs_session->key_enc_rx, TUNSTAR_KEY_TUN_RESPONDER_ENC,
                   hs_session->es_secret, peer->ss_secret, ee_secret);

    derive_kdf_key(hs_session->key_auth_tx, TUNSTAR_KEY_TUN_INITIATOR_AUTH,
                   hs_session->es_secret, peer->ss_secret, ee_secret);

    derive_kdf_key(hs_session->key_enc_tx, TUNSTAR_KEY_TUN_INITIATOR_ENC,
                   hs_session->es_secret, peer->ss_secret, ee_secret);

    memzero_32bytes_raw(ee_secret);
    memzero_32bytes_raw(hs_session->es_secret);
    memzero_32bytes_raw(hs_session->eph_priv_key);
    memzero_32bytes_raw(hs_session->eph_pub_key);

    WRITE_ONCE(hs_session->is_confirmed, true);
    atomic_set_release(&hs_session->is_ready, 1);

    // Non-NULL curr_session means this is a rekey (TX ring was empty)
    bool is_rekey_tx =
        (rcu_dereference_protected(peer->curr_session, lockdep_is_held(&peer->mgmt_lock)) != NULL);

    // Drain pre-rotation packets, publish the session, then flush in-flight ring enqueues
    proc_ring_peer_payload_tx(peer, hs_session);
    rotate_sessions(peer);
    synchronize_rcu();
    proc_ring_peer_payload_tx(peer, hs_session);

    // Rekey starts with an empty queue, so send a keepalive to confirm the session promptly
    if (is_rekey_tx)
        send_keepalive_on_rekey_tx(hs_session);

    hs_cb->attempt_no = 0;
    hs_cb->hs_state = TUNSTAR_HS_STATE_SESSION_INITIATOR;

    // Reschedule peer handshake worker to perform rekey upon session expiration
    mod_delayed_work(peer->wq_peer_mgmt,
                     &peer->work_peer_hs,
                     msecs_to_jiffies(TUNSTAR_SESSION_DURATION));

    mutex_unlock(&peer->mgmt_lock);

    /*
       NOTE:
       Edge case - if the initiator keeps sending timely rekey requests while
       never sending a single valid transport packet after receiving the reply,
       each new request re-arms work_peer_hs and replaces only hs_session.
       As a result, curr_session and prev_session on the responder remain alive
       beyond a single session lifetime. This is intentionally not handled here
       because it is extremely unlikely in normal operation (at least the previous
       session stays valid in prev), and the first arriving packet on the latest
       hs_session immediately rotates sessions back into sync.
    */

    return 0;
}

void do_work_adapter_hs(struct work_struct *work)
{
    struct adapter_priv *priv = container_of(work, struct adapter_priv, work_adapter_hs);

    int budget = TUNSTAR_HS_RX_BUDGET;

    while (budget > 0)
    {
        struct sk_buff *skb = ptr_ring_consume_bh(&priv->ring_adapter_hs_rx);

        if (!skb)
            break;

        --budget;

        struct sockaddr_in pkt_endpoint;
        memset(&pkt_endpoint, 0, sizeof(pkt_endpoint));
        pkt_endpoint.sin_family = AF_INET;
        pkt_endpoint.sin_addr.s_addr = ip_hdr(skb)->saddr;
        pkt_endpoint.sin_port = udp_hdr(skb)->source;

        u64 pkt_time = *(u64 *)skb->cb;

        if (skb_linearize(skb) != 0)
        {
            kfree_skb(skb);
            percpu_ref_put(&priv->pkts_ref);
            DEV_STATS_INC(priv->dev, rx_dropped);
            continue;
        }

        // Here skb->data points to the wrapper packet payload
        // (space for the packet type is guaranteed, verified earlier)
        u32 pkt_type;
        memcpy(&pkt_type, skb->data, sizeof(pkt_type));

        int res;

        switch (pkt_type)
        {
        case TUNSTAR_PKT_HS_REQ:
        {
            res = handle_hs_req_rx(skb, &pkt_endpoint, pkt_time, priv);
            break;
        }

        case TUNSTAR_PKT_HS_REP:
        {
            res = handle_hs_rep_rx(skb, &pkt_endpoint, pkt_time, priv);
            break;
        }
        }

        if (res != 0)
        {
            kfree_skb(skb);
            DEV_STATS_INC(priv->dev, rx_dropped);
        }
        else
        {
            consume_skb(skb);
        }

        percpu_ref_put(&priv->pkts_ref);
    }

    // If packets still remain in the queue (exited due to budget exhaustion), reschedule the worker
    if (!ptr_ring_empty(&priv->ring_adapter_hs_rx))
        queue_work(priv->wq_adapter_mgmt, &priv->work_adapter_hs);
}

void do_work_sessions_rotate(struct work_struct *work)
{
    struct peer *peer = container_of(work, struct peer, work_sessions_rotate);
    struct hs_cb *hs_cb = &peer->hs_cb;

    mutex_lock(&peer->mgmt_lock);

    // Ensure the handshake is still awaiting confirmation of an inbound session
    if (hs_cb->hs_state != TUNSTAR_HS_STATE_REP_SENT)
    {
        mutex_unlock(&peer->mgmt_lock);
        return;
    }

    struct session *hs_session =
        rcu_dereference_protected(hs_cb->hs_session, lockdep_is_held(&peer->mgmt_lock));

    // Verify that the pending session still exists and is the one confirmed by RX
    // (guards against a newer REQ replacing hs_session before the lock was acquired)
    if (!hs_session || !READ_ONCE(hs_session->is_confirmed))
    {
        mutex_unlock(&peer->mgmt_lock);
        return;
    }

    // Drain pre-rotation packets, publish the session, then flush in-flight ring enqueues
    proc_ring_peer_payload_tx(peer, hs_session);
    rotate_sessions(peer);
    synchronize_rcu();
    proc_ring_peer_payload_tx(peer, hs_session);

    hs_cb->attempt_no = 0;
    hs_cb->hs_state = TUNSTAR_HS_STATE_SESSION_RESPONDER;

    /*
       NOTE:
       1. No need to send a keepalive here if the queue of packets was empty, since
          the handshake is incoming.
       2. Leave work_peer_hs untouched: its deadline was armed upon sending the reply
          so that session lifetime stays aligned with the initiator's rekey schedule
          even when the first valid packet arrives late
    */

    mutex_unlock(&peer->mgmt_lock);
}

void do_work_peer_hs(struct work_struct *work)
{
    struct delayed_work *dwork = to_delayed_work(work);
    struct peer *peer = container_of(dwork, struct peer, work_peer_hs);
    struct hs_cb *hs_cb = &peer->hs_cb;
    struct sk_buff *skb = NULL;

    mutex_lock(&peer->mgmt_lock);

    // Exit if work_peer_hs was re-queued while waiting on mgmt_lock:
    // 1) A concurrent RX path (handshake or session rotation) updated the state
    //    and re-armed the timer.
    // 2) Unlikely, yet possible: in IDLE state, a second TX packet arrived in the
    //    brief window after this worker was dequeued (clearing PENDING) and before
    //    acquiring mgmt_lock, scheduling another immediate invocation. That follow-up
    //    invocation will initiate the handshake instead.
    // Both cases are completely safe and require no extra synchronization.
    if (delayed_work_pending(&peer->work_peer_hs))
        goto unlock_and_out;

    switch (hs_cb->hs_state)
    {
    case TUNSTAR_HS_STATE_IDLE:
    {
        // Extremely unlikely edge case (e.g., severe vCPU steal time before acquiring
        // mgmt_lock): a rekey invocation could be delayed while a concurrent inbound
        // handshake started and timed out via drop_hs(), resetting the state to IDLE
        // and draining the payload TX ring. Skip initiating a spurious handshake if
        // nothing is queued.
        if (ptr_ring_empty(&peer->ring_peer_payload_tx))
            goto unlock_and_out;

        fallthrough;
    }

    case TUNSTAR_HS_STATE_SESSION_INITIATOR:
    {
        struct session_table *session_table = &peer->priv->session_table;

        struct session *hs_session = create_session(peer, session_table);

        if (!hs_session)
        {
            drop_hs(peer);
            goto unlock_and_out;
        }

        hs_session->is_initiator = true;

        hs_cb->hs_state = TUNSTAR_HS_STATE_REQ_SENT;
        rcu_assign_pointer(hs_cb->hs_session, hs_session);
        hs_cb->attempt_no = 0;

        fallthrough;
    }

    case TUNSTAR_HS_STATE_REQ_SENT:
    {
        ++hs_cb->attempt_no;

        if (hs_cb->attempt_no > TUNSTAR_HS_MAX_ATTEMPTS)
        {
            drop_hs(peer);
            goto unlock_and_out;
        }

        struct session *hs_session =
            rcu_dereference_protected(hs_cb->hs_session, lockdep_is_held(&peer->mgmt_lock));

        if (generate_eph_key_pair(hs_session->eph_priv_key, hs_session->eph_pub_key) != 0 ||
            compute_ecdh_secret(hs_session->es_secret, hs_session->eph_priv_key, peer->st_pub_key) != 0)
        {
            drop_hs(peer);
            goto unlock_and_out;
        }

        u8 key_hs_req_auth[TUNSTAR_RAW_KEY_SIZE];
        derive_kdf_key(key_hs_req_auth, TUNSTAR_KEY_HS_REQ_AUTH, hs_session->es_secret, peer->ss_secret, NULL);

        u8 key_hs_req_enc[TUNSTAR_RAW_KEY_SIZE];
        derive_kdf_key(key_hs_req_enc, TUNSTAR_KEY_HS_REQ_ENC, hs_session->es_secret, NULL, NULL);

        skb = build_skb_hs_req(peer, key_hs_req_auth, key_hs_req_enc);

        memzero_32bytes_raw(key_hs_req_enc);
        memzero_32bytes_raw(key_hs_req_auth);

        // Schedule next retransmission attempt
        // (add jitter before the final attempt to desynchronize concurrent handshakes)
        unsigned long retry_delay_jiffies =
            msecs_to_jiffies(TUNSTAR_HS_DELAY(hs_cb->attempt_no));

        if (hs_cb->attempt_no == TUNSTAR_HS_MAX_ATTEMPTS)
            retry_delay_jiffies += msecs_to_jiffies(get_random_u32_below(TUNSTAR_HS_MAX_JITTER));

        queue_delayed_work(peer->wq_peer_mgmt, &peer->work_peer_hs, retry_delay_jiffies);

        break;
    }

    case TUNSTAR_HS_STATE_REP_SENT:
    case TUNSTAR_HS_STATE_SESSION_RESPONDER:
    {
        // Peer failed to send the first valid packet or missed its rekey deadline
        drop_hs(peer);
    }
    }

unlock_and_out:
    mutex_unlock(&peer->mgmt_lock);

    if (skb && !send_pkt_hs(peer, skb))
        kfree_skb(skb);
}
