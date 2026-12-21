/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file peer_table.c
 * @brief Tunstar peer table and lookup structures
 */

#include "peer_table.h"

#include <linux/errno.h>
#include <linux/jhash.h>
#include <linux/netdevice.h>
#include <linux/printk.h>
#include <linux/ptr_ring.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>

#include "crypto.h"
#include "peer.h"

void init_peer_table(struct peer_table *peer_table)
{
    INIT_LIST_HEAD(&peer_table->peer_list);
    peer_table->peer_count = 0;

    hash_init(peer_table->st_pub_key_hashes);

    peer_table->peer_net_tree_root = NULL;
}

/**
 * @brief Free all nodes in the peer subnet prefix tree iteratively
 * @param [in] root Root node of the prefix tree (may be NULL)
 */
static void free_peer_net_tree(struct peer_net_tree *root)
{
    if (!root)
        return;

    struct peer_net_tree *tree[64];
    int top = 0;

    tree[top++] = root;

    while (top > 0)
    {
        struct peer_net_tree *node = tree[--top];

        if (node->child[0])
            tree[top++] = node->child[0];

        if (node->child[1])
            tree[top++] = node->child[1];

        kfree(node);
    }
}

void clear_peer_table(struct peer_table *peer_table)
{
    free_peer_net_tree(peer_table->peer_net_tree_root);
    peer_table->peer_net_tree_root = NULL;

    struct peer *curr_peer;
    struct peer *tmp_peer;

    list_for_each_entry_safe(curr_peer, tmp_peer, &peer_table->peer_list, peer_list_node)
    {
        remove_peer(curr_peer, peer_table);
    }

    peer_table->peer_count = 0;
}

/**
 * @brief Validate IPv4 CIDR prefix length
 * @param [in] prefix_len Network prefix length
 * @return true - if the prefix length is within [0..32], false - otherwise
 */
static bool validate_prefix_len(u8 prefix_len)
{
    return prefix_len <= 32;
}

/**
 * @brief Validate IPv4 network address against its CIDR prefix length
 * @note  Rejects /31 subnets, non-zero host bits, and non-zero network addresses
 *        when prefix_len is 0 (only 0.0.0.0/0 is allowed).
 * @param [in] network IPv4 network address in network byte order
 * @param [in] prefix_len Network prefix length (0..32)
 * @return true - if the network address is valid for the given prefix length,
 *         false - otherwise
 */
static bool validate_network(__be32 network, u8 prefix_len)
{
    if (prefix_len == 31)
        return false;

    if (prefix_len == 32)
        return true;

    // If prefix_len == 0, we consider only the 0.0.0.0 network to be valid
    // (although 10.0.0.0/0 is equivalent to 0.0.0.0/0, we exclude invalid entries)
    if (prefix_len == 0 && network != 0)
        return false;

    __be32 host_mask = htonl(0xffffffffu >> prefix_len);

    if ((network & host_mask) != 0)
        return false;

    return true;
}

int add_peer_network(__be32 network, u8 prefix_len, struct peer *peer, struct peer_table *peer_table)
{
    if (!validate_prefix_len(prefix_len))
    {
        pr_err("Tunstar: failed to add peer network: invalid prefix length\n");
        return -EINVAL;
    }

    if (!validate_network(network, prefix_len))
    {
        pr_err("Tunstar: failed to add peer network: %pI4/%u is not a valid network address\n",
               &network,
               prefix_len);
        return -EINVAL;
    }

    struct peer_net_tree **node = &peer_table->peer_net_tree_root;
    struct peer_net_tree **first_allocated_node = NULL;
    u32 network_le = ntohl(network);

    for (u8 i = 0; i < prefix_len; ++i)
    {
        if (!*node)
        {
            *node = kzalloc(sizeof(**node), GFP_KERNEL);

            if (!*node)
                goto err_nomem;

            if (!first_allocated_node)
                first_allocated_node = node;
        }
        else if ((*node)->peer)
        {
            goto err_exists;
        }

        u8 bit = (network_le >> (31 - i)) & 1;
        node = &(*node)->child[bit];
    }

    if (*node)
        goto err_exists;

    *node = kzalloc(sizeof(**node), GFP_KERNEL);

    if (!*node)
        goto err_nomem;

    (*node)->peer = peer;

    return 0;

err_exists:
    pr_err("Tunstar: failed to add peer network: %pI4/%u overlaps with an existing network\n",
           &network,
           prefix_len);

    return -EEXIST;

err_nomem:
    pr_err("Tunstar: failed to allocate peer network tree node\n");

    if (first_allocated_node)
    {
        free_peer_net_tree(*first_allocated_node);
        *first_allocated_node = NULL;
    }

    return -ENOMEM;
}

struct peer *find_peer_by_ip(__be32 ip, const struct peer_table *peer_table)
{
    const struct peer_net_tree *node = peer_table->peer_net_tree_root;
    u32 ip_le = ntohl(ip);

    for (u8 i = 0; (i < 32) && node; ++i)
    {
        if (node->peer)
            return node->peer;

        u8 bit = (ip_le >> (31 - i)) & 1;
        node = node->child[bit];
    }

    if (!node)
        return NULL;

    return node->peer;
}

struct peer *find_peer_by_st_pub_key_b64(const char *st_pub_key_b64,
                                         const struct peer_table *peer_table)
{
    u8 st_pub_key[TUNSTAR_RAW_KEY_SIZE];

    if (decode_key_b64_to_raw(st_pub_key_b64, st_pub_key) != 0)
        return NULL;

    return find_peer_by_st_pub_key(st_pub_key, peer_table);
}

struct peer *find_peer_by_st_pub_key(const u8 *st_pub_key, const struct peer_table *peer_table)
{
    u32 st_pub_key_hash = jhash(st_pub_key, TUNSTAR_RAW_KEY_SIZE, 0);

    // Look up the bucket by hash
    struct peer *curr_peer;

    hash_for_each_possible(peer_table->st_pub_key_hashes,
                           curr_peer,
                           st_pub_key_hashes_node,
                           st_pub_key_hash)
    {
        // Compare full keys to resolve hash collisions
        if (memcmp(curr_peer->st_pub_key, st_pub_key, TUNSTAR_RAW_KEY_SIZE) == 0)
            return curr_peer;
    }

    return NULL;
}
