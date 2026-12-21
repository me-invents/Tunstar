/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file session.c
 * @brief Tunstar cryptographic peer session management interface
 */

#include "session.h"

#include <linux/bitops.h>
#include <linux/bug.h>
#include <linux/compiler.h>
#include <linux/container_of.h>
#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/minmax.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "peer.h"
#include "peer_table.h"

int init_session_table(struct session_table *session_table, struct peer_table *peer_table)
{
    if (peer_table->peer_count == 0)
    {
        session_table->session_slot_count = 0;
        session_table->sessions = NULL;
        return 0;
    }

    // 3 session slots per peer (current, previous, pending handshake)
    session_table->session_slot_count = peer_table->peer_count * 3;

    session_table->sessions = kvcalloc(session_table->session_slot_count,
                              sizeof(*session_table->sessions),
                              GFP_KERNEL);

    if (!session_table->sessions)
    {
        pr_err("Tunstar: failed to allocate session table\n");
        session_table->session_slot_count = 0;
        return -1;
    }

    atomic64_set(&session_table->session_gen, 0);

    return 0;
}

void clear_sessions_and_table(struct session_table *session_table, struct peer_table *peer_table)
{
    struct peer *curr_peer;

    // Detach sessions from every peer and unregister them
    list_for_each_entry(curr_peer, &peer_table->peer_list, peer_list_node)
    {
        clear_peer_sessions(curr_peer, session_table);
    }

    // Wait for all scheduled call_rcu(&session->rcu, release_session_rcu) callbacks to finish
    rcu_barrier();

    kvfree(session_table->sessions);
    session_table->sessions = NULL;
    session_table->session_slot_count = 0;
}

/**
 * @brief Find a free session slot index (0, 1, or 2) for the peer
 * @param [in] peer Peer
 * @param [in] session_table Session table
 * @param [out] slot_num Resolved free slot number (0, 1, or 2)
 * @return 0 - if a free slot was found, -ENOSPC - if all 3 slots are occupied
 */
static int find_free_peer_slot(const struct peer *peer,
                               const struct session_table *session_table,
                               u32 *slot_num)
{
    u32 slot_base = peer->index * 3;

    for (u32 slot = 0; slot < 3; ++slot)
    {
        if (!rcu_access_pointer(session_table->sessions[slot_base + slot]))
        {
            *slot_num = slot;
            return 0;
        }
    }

    return -ENOSPC;
}

struct session *create_session(struct peer *peer, struct session_table *session_table)
{
    u32 slot_num;

    if (unlikely(find_free_peer_slot(peer, session_table, &slot_num) != 0))
    {
        pr_err_ratelimited("Tunstar: failed to create session: no free session slot\n");
        WARN_ON_ONCE(1);
        return NULL;
    }

    // Allocate and zero-initialize session
    struct session *session = kzalloc(sizeof(*session), GFP_KERNEL);

    if (!session)
    {
        pr_err("Tunstar: failed to allocate peer session\n");
        return NULL;
    }

    atomic_set(&session->is_ready, 0);
    session->peer = peer;
    atomic64_set(&session->idle_begin_jiffies, jiffies);
    atomic64_set(&session->out_nonce8_last, 0);

    // Initialize replay filter
    session->nonce_filter.in_nonce8_max = 0;
    memset(&session->nonce_filter.bitmap, 0, sizeof(session->nonce_filter.bitmap));
    seqcount_init(&session->nonce_filter.bitmap_seq);

    // Initialize refcount = 2 (1 held by the session table, 1 returned to the caller)
    kref_init(&session->refcount);
    kref_get(&session->refcount);

    u32 slot_index = peer->index * 3 + slot_num;

    // Generate a non-zero 48-bit monotonic generation counter
    u64 gen = atomic64_inc_return(&session_table->session_gen) & 0xFFFFFFFFFFFFULL;

    if (unlikely(gen == 0))
        gen = atomic64_inc_return(&session_table->session_gen) & 0xFFFFFFFFFFFFULL;

    // session_in_id layout: [48-bit generation | 16-bit slot index]
    session->session_in_id = (gen << 16) | slot_index;

    rcu_assign_pointer(session_table->sessions[slot_index], session);

    return session;
}

void unregister_session(struct session *session, struct session_table *session_table)
{
    if (!session || session->session_in_id == 0)
        return;

    u32 slot_index = session->session_in_id & 0xFFFF;

    if (likely(slot_index < session_table->session_slot_count &&
               rcu_access_pointer(session_table->sessions[slot_index]) == session))
    {
        RCU_INIT_POINTER(session_table->sessions[slot_index], NULL);
        put_session(session);
    }
}

struct session *get_curr_session_of_peer(struct peer *peer)
{
    rcu_read_lock();

    struct session *curr_session = rcu_dereference(peer->curr_session);

    // Ensure do not acquire a reference to a session that is already being destroyed
    if (curr_session && !kref_get_unless_zero(&curr_session->refcount))
        curr_session = NULL;

    rcu_read_unlock();

    return curr_session;
}

struct session *get_session_by_session_in_id(u64 session_in_id, struct session_table *session_table)
{
    if (unlikely(session_in_id == 0))
        return NULL;

    u32 slot_index = session_in_id & 0xFFFF;

    // Bounds check against the sessions array in session table
    if (unlikely(!session_table ||
                 !session_table->sessions ||
                 slot_index >= session_table->session_slot_count))
    {
        return NULL;
    }

    rcu_read_lock();

    struct session *session = rcu_dereference(session_table->sessions[slot_index]);

    if (session)
    {
        // Verify full 64-bit ID match to prevent collisions when a slot is reused
        // by a newer session, and ensure the session is not already being destroyed
        if (READ_ONCE(session->session_in_id) != session_in_id ||
            !kref_get_unless_zero(&session->refcount))
        {
            session = NULL;
        }
    }

    rcu_read_unlock();

    return session;
}

struct session *get_ready_session_by_session_in_id(u64 session_in_id,
                                                   struct session_table *session_table)
{
    struct session *session = get_session_by_session_in_id(session_in_id, session_table);

    if (unlikely(session && !atomic_read_acquire(&session->is_ready)))
    {
        put_session(session);
        return NULL;
    }

    return session;
}

/**
 * @brief RCU callback that frees the session
 * @param [in] rcu RCU head embedded in struct session
 */
static void release_session_rcu(struct rcu_head *rcu)
{
    struct session *session = container_of(rcu, struct session, rcu);

    // Explicit memzero of keys and secrets is omitted:
    // kfree_sensitive() wipes the entire object before freeing
    kfree_sensitive(session);
}

/**
 * @brief Kref release callback invoked when the last session reference is dropped
 * @param [in] kref Reference counter embedded in struct session
 */
static void release_session(struct kref *kref)
{
    struct session *session = container_of(kref, struct session, refcount);

    // Defer actual memory deallocation until all active RCU read-side critical sections
    // complete (prevents use-after-free between rcu_dereference and kref_get_unless_zero)
    call_rcu(&session->rcu, release_session_rcu);
}

void put_session(struct session *session)
{
    if (session)
        kref_put(&session->refcount, release_session);
}

bool precheck_nonce_filter(u64 in_nonce8, const struct nonce_filter *nonce_filter)
{
    if (unlikely(in_nonce8 == 0))
        return false;

    unsigned seq;
    bool valid;

    do
    {
        seq = read_seqcount_begin(&nonce_filter->bitmap_seq);

        u64 in_nonce8_max = nonce_filter->in_nonce8_max;

        if (in_nonce8 > in_nonce8_max)
        {
            valid = true;
        }
        else
        {
            u64 diff = in_nonce8_max - in_nonce8;

            // Packet is too old (outside the nonce window)
            if (diff >= TUNSTAR_NONCE_WINDOW_SIZE)
            {
                valid = false;
            }
            // Packet is within the nonce window
            else
            {
                valid = !test_bit(diff, nonce_filter->bitmap);
            }
        }
    } while (read_seqcount_retry(&nonce_filter->bitmap_seq, seq));

    return valid;
}

bool check_and_update_nonce_filter(u64 in_nonce8, struct nonce_filter *nonce_filter)
{
    if (unlikely(in_nonce8 == 0))
        return false;

    write_seqcount_begin(&nonce_filter->bitmap_seq);

    // Received a newer packet (advance the sliding window)
    if (in_nonce8 > nonce_filter->in_nonce8_max)
    {
        u64 diff = in_nonce8 - nonce_filter->in_nonce8_max;

        // Clamp the shift to the window size to avoid overflow when casting u64 to unsigned int
        // (since bitmap_shift_left() takes an unsigned int)
        unsigned shift = min_t(u64, diff, TUNSTAR_NONCE_WINDOW_SIZE);

        // Shift the sliding window bitmap
        bitmap_shift_left(nonce_filter->bitmap, nonce_filter->bitmap, shift, TUNSTAR_NONCE_WINDOW_SIZE);
        nonce_filter->in_nonce8_max = in_nonce8;
        __set_bit(0, nonce_filter->bitmap);
    }
    // Received an out-of-order (delayed) packet
    else
    {
        u64 l_diff = nonce_filter->in_nonce8_max - in_nonce8;

        // Reject if the packet is outside the window or is a duplicate
        // (if not a duplicate, __test_and_set_bit() sets the bit and returns false)
        if (l_diff >= TUNSTAR_NONCE_WINDOW_SIZE || __test_and_set_bit(l_diff, nonce_filter->bitmap))
        {
            write_seqcount_end(&nonce_filter->bitmap_seq);
            return false;
        }
    }

    write_seqcount_end(&nonce_filter->bitmap_seq);

    return true;
}
