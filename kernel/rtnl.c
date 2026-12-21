/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file rtnl.c
 * @brief RTNL interface for Tunstar adapter management
 */

#include "rtnl.h"

#include <linux/module.h>
#include <linux/printk.h>
#include <net/rtnetlink.h>

#include "adapter.h"

/**
 * @brief Tunstar RTNL link operations
 */
static struct rtnl_link_ops rtnl_ops = {
    .kind = "tunstar",
    .priv_size = sizeof(struct adapter_priv),
    .setup = adapter_setup
};

int register_rtnl(void)
{
    int res = rtnl_link_register(&rtnl_ops);

    if (res)
    {
        pr_err("Tunstar: failed to register RTNL link: %d\n", res);
        return -1;
    }

    return 0;
}

void unregister_rtnl(void)
{
    rtnl_link_unregister(&rtnl_ops);
}
