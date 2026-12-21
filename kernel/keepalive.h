/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file keepalive.h
 * @brief Keepalive management
 */

#ifndef TUNSTAR_KEEPALIVE_H
#define TUNSTAR_KEEPALIVE_H

#include <linux/workqueue.h>

struct session;

/**
 * @brief Workqueue handler for periodic peer keepalive transmission
 * @note  Executed in process context via peer->wq_peer_mgmt. Checks session
 *        inactivity based on idle_begin_jiffies, transmits a keepalive packet
 *        if the idle interval has elapsed, and re-arms the delayed work timer.
 * @param [in] work Work item embedded in struct peer (work_keepalive)
 */
void do_work_keepalive(struct work_struct *work);

/**
 * @brief Send a keepalive packet upon an outbound rekey when the peer's ring buffer for
 *        delayed payload TX packets is empty (to accelerate session establishment upon
 *        receipt of the first valid packet)
 * @note  Caller must hold peer->mgmt_lock
 * @param [in] curr_session Current peer's session (just established locally)
 */
void send_keepalive_on_rekey_tx(struct session *curr_session);

#endif // TUNSTAR_KEEPALIVE_H
