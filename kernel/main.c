/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file main.c
 * @brief Kernel module entry point and general logic
 */

#include <linux/kernel.h>
#include <linux/module.h>

#include "rtnl.h"
#include "genl.h"

#ifndef TUNSTAR_VERSION
#define TUNSTAR_VERSION "0.0.0"
#endif

static int __init tunstar_init(void)
{
    pr_info("Tunstar: loading kernel module...\n");

    if (register_rtnl() != 0)
    {
        pr_info("Tunstar: failed to load kernel module\n");
        return -1;
    }

    if (register_genl() != 0)
    {
        pr_info("Tunstar: failed to load kernel module\n");
        unregister_rtnl();
        return -1;
    }

    pr_info("Tunstar: kernel module loaded successfully\n");

    return 0;
}

static void __exit tunstar_exit(void)
{
    pr_info("Tunstar: unloading kernel module...\n");
    unregister_genl();
    unregister_rtnl();
    pr_info("Tunstar: kernel module unloaded\n");
}

module_init(tunstar_init);
module_exit(tunstar_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("me-invents");
MODULE_DESCRIPTION("Tunstar virtual adapter kernel module");
MODULE_VERSION(TUNSTAR_VERSION);
