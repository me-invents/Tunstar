/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file genl.h
 * @brief Generic Netlink interface for Tunstar configuration
 */

#ifndef TUNSTAR_GENL_H
#define TUNSTAR_GENL_H

/**
 * @brief Register the Tunstar Generic Netlink family
 * @return 0 - success, -1 - otherwise
 */
int register_genl(void);

/**
 * @brief Unregister the Tunstar Generic Netlink family
 */
void unregister_genl(void);

#endif // TUNSTAR_GENL_H
