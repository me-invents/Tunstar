/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file peer_table.h
 * @brief Tunstar peer table and lookup structures
 */

#ifndef TUNSTAR_PEER_TABLE_H
#define TUNSTAR_PEER_TABLE_H

#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/types.h>

/** Maximum peer count (must be <= 21845 so 3 slots per peer fit into the 16-bit slot index) */
#define TUNSTAR_MAX_PEERS_COUNT 1000

/** Number of hash buckets bits for the peer static public key hash table
    (1024 buckets for TUNSTAR_MAX_PEERS_COUNT = 1000) */
#define TUNSTAR_PEER_ST_PUB_KEY_HASH_BITS 10

struct peer;

/**
 * @struct peer_net_tree
 * @brief Node in the binary prefix tree mapping VPN subnets to peers
 */
struct peer_net_tree
{
    struct peer_net_tree *child[2]; /**< Child branches for address bits 0 and 1 */
    struct peer *peer;              /**< Owning peer (NULL for intermediate nodes) */
};

/**
 * @struct peer_table
 * @brief Container managing registered peers
 */
struct peer_table
{
    struct list_head peer_list; /**< List of registered peers */
    u32 peer_count;             /**< Registered peer count */

    /** Hash table mapping static public keys to peers */
    DECLARE_HASHTABLE(st_pub_key_hashes, TUNSTAR_PEER_ST_PUB_KEY_HASH_BITS);

    struct peer_net_tree *peer_net_tree_root; /**< Root of the peer VPN subnet prefix tree */
};

/**
 * @brief Initialize peer table
 * @param [in, out] peer_table Peer table
 */
void init_peer_table(struct peer_table *peer_table);

/**
 * @brief Clear peer table and free allocated peers
 * @note  There must be no concurrent readers when this function is called.
 *        This is guaranteed by calling it exclusively from the adapter destructor.
 * @param [in, out] peer_table Peer table
 */
void clear_peer_table(struct peer_table *peer_table);

/**
 * @brief Add a peer's subnet to the prefix lookup tree
 * @note  Must only be called when the adapter is not being destroyed and is not
 *        in the link-up state. This is enforced by the Generic Netlink handler.
 * @param [in] network Peer network address in network byte order (big-endian)
 * @param [in] prefix_len Peer network prefix length
 * @param [in] peer Peer
 * @param [in, out] peer_table Peer table
 * @return 0 - on success, otherwise a negative error code
 */
int add_peer_network(__be32 network, u8 prefix_len, struct peer *peer, struct peer_table *peer_table);

/**
 * @brief Find a peer by packet IPv4 address
 * @note  Must only be called while the peer table is static. This is guaranteed
 *        because lookups occur only when the adapter is linked up and modifying peers
 *        is prohibited.
 * @param [in] ip IPv4 address in network byte order (big-endian)
 * @param [in] peer_table Peer table
 * @return Peer - if found, NULL - otherwise
 */
struct peer *find_peer_by_ip(__be32 ip, const struct peer_table *peer_table);

/**
 * @brief Find a peer by its Base64 static public key
 * @param [in] st_pub_key_b64 Base64 44-byte static public key
 * @param [in] peer_table Peer table
 * @return Peer - if found, NULL - otherwise
 */
struct peer *find_peer_by_st_pub_key_b64(const char *st_pub_key_b64,
                                         const struct peer_table *peer_table);

/**
 * @brief Find a peer by its 32-byte raw static public key
 * @param [in] st_pub_key Raw 32-byte static public key
 * @param [in] peer_table Peer table
 * @return Peer - if found, NULL - otherwise
 */
struct peer *find_peer_by_st_pub_key(const u8 *st_pub_key, const struct peer_table *peer_table);

#endif // TUNSTAR_PEER_TABLE_H
