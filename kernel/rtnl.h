/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file rtnl.h
 * @brief RTNL interface for Tunstar adapter management
 */

#ifndef TUNSTAR_RTNL_H
#define TUNSTAR_RTNL_H

/**
 * @brief Register the Tunstar RTNL link type
 * @return 0 - success, otherwise a negative error code
 */
int register_rtnl(void);

/**
 * @brief Unregister the Tunstar RTNL link type
 */
void unregister_rtnl(void);

#endif // TUNSTAR_RTNL_H
