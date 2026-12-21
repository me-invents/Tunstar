/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file work_modes.h
 * @brief Application operating modes
 */

#pragma once

#include <cstdint>
#include <string>

#include "config.h"
#include "rtnl.h"
#include "genl.h"

/**
 * @enum WorkMode
 * @brief Application operating mode
 */
enum class WorkMode
{
    Unknown,      /**< Unknown or unspecified mode */
    KeysGenerate, /**< Generate X25519 security keys */
    HealthCheck,  /**< Check configuration file health */
    OpenAdapter,  /**< Create and configure the adapter */
    CloseAdapter, /**< Remove the adapter */
    RestoreDns,   /**< Restore pre-adapter DNS configuration from backup */
    SetFwmark,    /**< Set fwmark for the adapter */
    ResetFwmark,  /**< Reset fwmark for the adapter */
};

namespace work_modes
{
    /**
     * @brief Get a mode message for the specified operating mode
     * @param [in] workMode Application operating mode
     * @return Mode message
     */
    const std::string& getModeMsg(WorkMode workMode);

    /**
     * @brief Generate an X25519 key pair and output it in Base64 format
     * @return true - if the key pair was generated successfully
     */
    bool generateKeys();

    /**
     * @brief Validate the configuration file and output diagnostics
     * @param [in] configFpath Path to the configuration file
     * @return true - on success
     */
    bool checkHealth(const std::string& configFpath);

    /**
     * @brief Create and configure Tunstar network adapter
     *        (static private key, listening port, peers)
     * @param [in] config Validated configuration
     * @param [in, out] rtnl Initialized RTNETLINK client
     * @param [in, out] genl Initialized Generic Netlink client
     * @param [out] ifindex Interface index of the created adapter
     * @return true - on success
     */
    bool createAdapter(Config& config, Rtnl& rtnl, Genl& genl, int& ifindex);

    /**
     * @brief Remove the Tunstar network adapter
     * @param [in] config Validated configuration
     * @param [in,out] rtnl Initialized RTNETLINK client
     * @param [in,out] genl Initialized Generic Netlink client
     * @param [out] fwmark Fwmark retrieved from the adapter before removal
     * @return true - if the adapter was verified and removed successfully
     */
    bool closeAdapter(Config& config, Rtnl& rtnl, Genl& genl, uint32_t& fwmark);

    /**
     * @brief Set adapter address and MTU
     * @param [in] config Validated configuration
     * @param [in, out] rtnl Initialized RTNETLINK client
     * @param [in] ifindex Interface index of the adapter
     * @return true - on success
     */
    bool setAddressAndMtu(Config& config, Rtnl& rtnl, int ifindex);

    /**
     * @brief Apply DNS settings specified in the configuration
     * @param [in] config Validated configuration
     * @param [in,out] rtnl Initialized RTNETLINK client (used to remove the adapter on failure)
     * @param [in] ifindex Interface index of the adapter
     * @return true - if DNS settings were applied or skipped according to configuration
     */
    bool setDns(Config& config, Rtnl& rtnl, int ifindex);

    /**
     * @brief Restore pre-adapter DNS configuration if a backup remains
     * @note Overload used when closing the adapter
     * @param [in] config Validated configuration
     * @return true - if DNS configuration was restored, skipped, or no backup was found
     */
    bool restoreDns(Config& config);

    /**
     * @brief Restore pre-adapter DNS configuration if a backup remains
     * @note Overload used in standalone RestoreDns mode or for rollback on error
     * @return true - if DNS configuration was restored or no backup was found
     */
    bool restoreDns(bool standAloneMode = false);

    /**
     * @brief Bring adapter up
     * @param [in] config Validated configuration
     * @param [in,out] rtnl Initialized RTNETLINK client
     * @param [in] ifindex Interface index of the adapter
     * @return true - on success
     */
    bool bringAdapterUp(Config& config, Rtnl& rtnl, int ifindex);

    /**
     * @brief Configure routes and policy routing rules
     * @param [in] config Validated configuration
     * @param [in,out] rtnl Initialized RTNETLINK client
     * @param [in,out] genl Initialized Generic Netlink client
     * @param [in] ifindex Interface index of the target adapter
     * @return true - if routing was configured successfully or autorouting is disabled
     */
    bool setRoutesAndRules(Config& config, Rtnl& rtnl, Genl& genl, int ifindex);

    /**
     * @brief Remove policy routing rules associated with the adapter fwmark
     * @param [in] config Validated configuration
     * @param [in, out] rtnl Initialized RTNETLINK client
     * @param [in] fwmark Fwmark associated with the custom routing table
     * @return true - if routing rules were removed successfully or autorouting is disabled
     */
    bool resetRoutingRules(Config& config, Rtnl& rtnl, uint32_t fwmark);

    /**
     * @brief Execute post-up commands specified in the configuration
     * @param [in] config Validated configuration
     * @return true - if all post-up commands completed successfully
     */
    bool runPostUpCmds(Config& config);

    /**
     * @brief Execute post-down commands specified in the configuration
     * @param [in] config Validated configuration
     * @return true - if all post-down commands completed successfully
     */
    bool runPostDownCmds(Config& config);

    /**
     * @brief Set or reset the fwmark on an existing Tunstar adapter
     * @param [in] adapterName Name of the target Tunstar adapter
     * @param [in] fwmark Fwmark value to apply (0 to reset)
     * @param [in,out] rtnl Initialized RTNETLINK client
     * @param [in,out] genl Initialized Generic Netlink client
     * @return true - if the fwmark was updated successfully
     */
    bool setFwmark(const std::string& adapterName, uint32_t fwmark, Rtnl& rtnl, Genl& genl);

} // namespace work_modes
