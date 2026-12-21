/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file genl.c
 * @brief Generic Netlink interface for Tunstar configuration
 */

#include "genl.h"

#include <linux/errno.h>
#include <linux/in.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/printk.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/types.h>
#include <net/genetlink.h>
#include <net/rtnetlink.h>

#include "adapter.h"
#include "crypto.h"
#include "peer.h"
#include "peer_table.h"

/**
 * @brief Tunstar Generic Netlink commands
 */
enum
{
    TUNSTAR_CMD_UNSPEC,
    TUNSTAR_CMD_SET_PARAMS,
    TUNSTAR_CMD_SET_FWMARK,
    TUNSTAR_CMD_GET_FWMARK,
    TUNSTAR_CMD_ADD_PEER,
    TUNSTAR_CMD_ADD_PEER_NETWORK,
    __TUNSTAR_CMD_MAX,
};

/**
 * @brief Tunstar Generic Netlink attributes used for adapter configuration and peer management
 */
enum
{
    TUNSTAR_ATTR_UNSPEC,
    TUNSTAR_ATTR_IFINDEX,
    TUNSTAR_ATTR_ST_KEY,
    TUNSTAR_ATTR_LISTENING_PORT,
    TUNSTAR_ATTR_FWMARK,
    TUNSTAR_ATTR_NETWORK,
    TUNSTAR_ATTR_PREFIX_LEN,
    TUNSTAR_ATTR_ST_ENDPOINT_IP,
    TUNSTAR_ATTR_ST_ENDPOINT_PORT,
    TUNSTAR_ATTR_KEEPALIVE,
    __TUNSTAR_ATTR_MAX
};

/**
 * @brief Generic Netlink attribute validation policy
 */
static const struct nla_policy nla_policy[__TUNSTAR_ATTR_MAX] =
{
    [TUNSTAR_ATTR_IFINDEX] =
    {
        .type = NLA_S32,
    },
    [TUNSTAR_ATTR_ST_KEY] = {
        .type = NLA_NUL_STRING,
        .len = TUNSTAR_KEY_BASE64_SIZE,
    },
    [TUNSTAR_ATTR_LISTENING_PORT] =
    {
        .type = NLA_U16,
    },
    [TUNSTAR_ATTR_FWMARK] =
    {
        .type = NLA_U32,
    },
    [TUNSTAR_ATTR_NETWORK] =
    {
        .type = NLA_U32,
    },
    [TUNSTAR_ATTR_PREFIX_LEN] =
    {
        .type = NLA_U8,
    },
    [TUNSTAR_ATTR_ST_ENDPOINT_IP] =
    {
        .type = NLA_U32,
    },
    [TUNSTAR_ATTR_ST_ENDPOINT_PORT] =
    {
        .type = NLA_U16,
    },
    [TUNSTAR_ATTR_KEEPALIVE] =
    {
        .type = NLA_U32,
    },
};

static struct genl_family genl_family;

/**
 * @brief Lookup a Tunstar adapter by ifindex.
 *        The returned device reference must be released using dev_put().
 * @param [in] info Generic Netlink request
 * @return Network device - on success, NULL - otherwise
 */
static struct net_device *lookup_device(struct genl_info *info)
{
    int ifindex = nla_get_s32(info->attrs[TUNSTAR_ATTR_IFINDEX]);

    struct net_device *dev = dev_get_by_index(&init_net, ifindex);

    if (!dev)
    {
        pr_err("Tunstar: failed to find interface by ifindex=%d\n", ifindex);
        return NULL;
    }

    // Verify that the interface is a Tunstar adapter
    if (!dev->rtnl_link_ops || strcmp(dev->rtnl_link_ops->kind, "tunstar") != 0)
    {
        pr_err("Tunstar: interface '%s' is not a Tunstar adapter\n", dev->name);
        dev_put(dev);
        return NULL;
    }

    return dev;
}

/**
 * @brief Handle adapter cryptographic and listening parameters setting request
 * @param [in] skb Generic Netlink request buffer
 * @param [in] info Generic Netlink request information
 * @return 0 - success, negative error code - otherwise
 */
static int cmd_set_params(struct sk_buff *skb, struct genl_info *info)
{
    if (!info ||
        !info->attrs[TUNSTAR_ATTR_IFINDEX] ||
        !info->attrs[TUNSTAR_ATTR_ST_KEY] ||
        !info->attrs[TUNSTAR_ATTR_LISTENING_PORT])
    {
        pr_err("Tunstar: failed to set params: invalid Generic Netlink request\n");
        return -EINVAL;
    }

    // While holding rtnl_lock(), the adapter state cannot be changed concurrently via Rtnl
    rtnl_lock();

    struct net_device *dev = lookup_device(info);

    if (!dev)
    {
        rtnl_unlock();
        return -ENODEV;
    }

    // Check that the adapter is not in the process of being removed
    if (dev->reg_state != NETREG_REGISTERED)
    {
        dev_put(dev);
        rtnl_unlock();
        return -ENODEV;
    }

    // Check that the adapter is not in the "linked up" state
    if (netif_running(dev))
    {
        dev_put(dev);
        rtnl_unlock();
        return -EBUSY;
    }

    const char *st_priv_key_b64 = nla_data(info->attrs[TUNSTAR_ATTR_ST_KEY]);

    __be16 listening_port = (__be16)nla_get_u16(info->attrs[TUNSTAR_ATTR_LISTENING_PORT]);

    struct adapter_priv *priv = netdev_priv(dev);

    int res = set_adapter_params(priv, st_priv_key_b64, listening_port);

    dev_put(dev);
    rtnl_unlock();

    if (res)
        return res;

    return 0;
}

/**
 * @brief Handle fwmark setting request
 * @param [in] skb Generic Netlink request buffer
 * @param [in] info Generic Netlink request information
 * @return 0 - success, negative error code - otherwise
 */
static int cmd_set_fwmark(struct sk_buff *skb, struct genl_info *info)
{
    if (!info ||
        !info->attrs[TUNSTAR_ATTR_IFINDEX] ||
        !info->attrs[TUNSTAR_ATTR_FWMARK])
    {
        pr_err("Tunstar: failed to set fwmark: invalid Generic Netlink request\n");
        return -EINVAL;
    }

    rtnl_lock();

    struct net_device *dev = lookup_device(info);

    if (!dev)
    {
        rtnl_unlock();
        return -ENODEV;
    }

    if (dev->reg_state != NETREG_REGISTERED)
    {
        dev_put(dev);
        rtnl_unlock();
        return -ENODEV;
    }

    u32 fwmark = nla_get_u32(info->attrs[TUNSTAR_ATTR_FWMARK]);

    struct adapter_priv *priv = netdev_priv(dev);

    set_adapter_fwmark(priv, fwmark);

    dev_put(dev);
    rtnl_unlock();

    return 0;
}

/**
 * @brief Handle fwmark getting request
 * @param [in] skb Generic Netlink request buffer
 * @param [in] info Generic Netlink request information
 * @return 0 - success, negative error code - otherwise
 */
static int cmd_get_fwmark(struct sk_buff *skb, struct genl_info *info)
{
    if (!info ||
        !info->attrs[TUNSTAR_ATTR_IFINDEX])
    {
        pr_err("Tunstar: failed to get fwmark: invalid Generic Netlink request\n");
        return -EINVAL;
    }

    rtnl_lock();

    struct net_device *dev = lookup_device(info);

    if (!dev)
    {
        rtnl_unlock();
        return -ENODEV;
    }

    if (dev->reg_state != NETREG_REGISTERED)
    {
        dev_put(dev);
        rtnl_unlock();
        return -ENODEV;
    }

    struct adapter_priv *priv = netdev_priv(dev);

    u32 fwmark = get_adapter_fwmark(priv);

    dev_put(dev);
    rtnl_unlock();

    struct sk_buff *response_skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);

    if (!response_skb)
    {
        pr_err("Tunstar: failed to get fwmark: failed to allocate response message\n");
        return -ENOMEM;
    }

    void *hdr = genlmsg_put_reply(response_skb, info, &genl_family, 0, TUNSTAR_CMD_GET_FWMARK);

    if (!hdr)
    {
        pr_err("Tunstar: failed to get fwmark: failed to create Generic Netlink reply header\n");
        nlmsg_free(response_skb);

        return -EMSGSIZE;
    }

    if (nla_put_u32(response_skb, TUNSTAR_ATTR_FWMARK, fwmark) != 0)
    {
        pr_err("Tunstar: failed to get fwmark: failed to append fwmark attribute to reply message\n");
        genlmsg_cancel(response_skb, hdr);
        nlmsg_free(response_skb);
        return -EMSGSIZE;
    }

    genlmsg_end(response_skb, hdr);

    int res = genlmsg_reply(response_skb, info);

    if (res)
    {
        pr_err("Tunstar: failed to get fwmark: failed to send reply message: %d\n", res);
        return res;
    }

    return 0;
}

/**
 * @brief Handle peer addition request
 * @param [in] skb Generic Netlink request buffer
 * @param [in] info Generic Netlink request information
 * @return 0 - success, negative error code - otherwise
 */
static int cmd_add_peer(struct sk_buff *skb, struct genl_info *info)
{
    if (!info ||
        !info->attrs[TUNSTAR_ATTR_IFINDEX] ||
        !info->attrs[TUNSTAR_ATTR_ST_KEY] ||
        !info->attrs[TUNSTAR_ATTR_ST_ENDPOINT_IP] ||
        !info->attrs[TUNSTAR_ATTR_ST_ENDPOINT_PORT] ||
        !info->attrs[TUNSTAR_ATTR_KEEPALIVE])
    {
        pr_err("Tunstar: failed to add peer: invalid Generic Netlink request\n");
        return -EINVAL;
    }

    rtnl_lock();

    struct net_device *dev = lookup_device(info);

    if (!dev)
    {
        rtnl_unlock();
        return -ENODEV;
    }

    if (dev->reg_state != NETREG_REGISTERED)
    {
        dev_put(dev);
        rtnl_unlock();
        return -ENODEV;
    }

    if (netif_running(dev))
    {
        dev_put(dev);
        rtnl_unlock();
        return -EBUSY;
    }

    const char *st_pub_key_b64 = nla_data(info->attrs[TUNSTAR_ATTR_ST_KEY]);

    struct sockaddr_in st_endpoint = {0};
    st_endpoint.sin_family = AF_INET;
    st_endpoint.sin_addr.s_addr = (__be32)nla_get_u32(info->attrs[TUNSTAR_ATTR_ST_ENDPOINT_IP]);
    st_endpoint.sin_port = (__be16)nla_get_u16(info->attrs[TUNSTAR_ATTR_ST_ENDPOINT_PORT]);

    u32 keepalive = nla_get_u32(info->attrs[TUNSTAR_ATTR_KEEPALIVE]);

    struct adapter_priv *priv = netdev_priv(dev);

    int res = add_peer(priv, st_pub_key_b64, &st_endpoint, keepalive);

    dev_put(dev);
    rtnl_unlock();

    if (res)
        return res;

    return 0;
}

/**
 * @brief Handle peer network addition request
 * @param [in] skb Generic Netlink request buffer
 * @param [in] info Generic Netlink request information
 * @return 0 - success, negative error code - otherwise
 */
static int cmd_add_peer_network(struct sk_buff *skb, struct genl_info *info)
{
    if (!info ||
        !info->attrs[TUNSTAR_ATTR_IFINDEX] ||
        !info->attrs[TUNSTAR_ATTR_ST_KEY] ||
        !info->attrs[TUNSTAR_ATTR_NETWORK] ||
        !info->attrs[TUNSTAR_ATTR_PREFIX_LEN])
    {
        pr_err("Tunstar: failed to add peer network: invalid Generic Netlink request\n");
        return -EINVAL;
    }

    rtnl_lock();

    struct net_device *dev = lookup_device(info);

    if (!dev)
    {
        rtnl_unlock();
        return -ENODEV;
    }

    if (dev->reg_state != NETREG_REGISTERED)
    {
        dev_put(dev);
        rtnl_unlock();
        return -ENODEV;
    }

    if (netif_running(dev))
    {
        dev_put(dev);
        rtnl_unlock();
        return -EBUSY;
    }

    const char *st_pub_key_b64 = nla_data(info->attrs[TUNSTAR_ATTR_ST_KEY]);

    struct adapter_priv *priv = netdev_priv(dev);

    struct peer *peer = find_peer_by_st_pub_key_b64(st_pub_key_b64, &priv->peer_table);

    if (!peer)
    {
        pr_err("Tunstar: failed to add peer network: peer not found\n");
        dev_put(dev);
        rtnl_unlock();
        return -ENOENT;
    }

    __be32 network = (__be32)nla_get_u32(info->attrs[TUNSTAR_ATTR_NETWORK]);

    u8 prefix_len = nla_get_u8(info->attrs[TUNSTAR_ATTR_PREFIX_LEN]);

    int res = add_peer_network(network, prefix_len, peer, &priv->peer_table);

    dev_put(dev);
    rtnl_unlock();

    if (res)
        return res;

    return 0;
}

/**
 * @brief Tunstar Generic Netlink operations
 */
static const struct genl_ops genl_ops[] =
{
    {
        .cmd = TUNSTAR_CMD_SET_PARAMS,
        .policy = nla_policy,
        .doit = cmd_set_params,
        .flags = GENL_ADMIN_PERM,
    },
    {
        .cmd = TUNSTAR_CMD_SET_FWMARK,
        .policy = nla_policy,
        .doit = cmd_set_fwmark,
        .flags = GENL_ADMIN_PERM,
    },
    {
        .cmd = TUNSTAR_CMD_GET_FWMARK,
        .policy = nla_policy,
        .doit = cmd_get_fwmark,
        .flags = GENL_ADMIN_PERM,
    },
    {
        .cmd = TUNSTAR_CMD_ADD_PEER,
        .policy = nla_policy,
        .doit = cmd_add_peer,
        .flags = GENL_ADMIN_PERM,
    },
    {
        .cmd = TUNSTAR_CMD_ADD_PEER_NETWORK,
        .policy = nla_policy,
        .doit = cmd_add_peer_network,
        .flags = GENL_ADMIN_PERM,
    },
};

/**
 * @brief Tunstar Generic Netlink family descriptor
 */
static struct genl_family genl_family =
{
    .name = "tunstar",
    .version = 1,
    .maxattr = __TUNSTAR_ATTR_MAX - 1,
    .ops = genl_ops,
    .parallel_ops = false, // Parallel operations are forbidden
    .n_ops = ARRAY_SIZE(genl_ops),
};

int register_genl(void)
{
    int res;

    res = genl_register_family(&genl_family);

    if (res)
    {
        pr_err("Tunstar: failed to register Generic Netlink family: %d\n", res);
        return -1;
    }

    return 0;
}

void unregister_genl(void)
{
    genl_unregister_family(&genl_family);
}
