/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file rtnl.h
 * @brief RTNETLINK client for adapter, address, route and rule management.
 */

#pragma once

#include <cstdint>
#include <string>

#include "i_netlink.h"

class Rtnl : public INetlink
{
public:
    /**
     * @brief Destructor
     */
    ~Rtnl() override = default;

    /**
     * @brief Open and initialize RTNETLINK communication
     * @return true - if initialization completed successfully
     */
    bool open() override;

    /**
     * @brief Get Tunstar adapter kind
     * @return Tunstar adapter kind
     */
    const std::string tunstarKind() const;

    /**
     * @brief Create a Tunstar network adapter
     * @param [in] ifName Adapter name
     * @return true - if the adapter was successfully created
     */
    bool createAdapter(const std::string& ifName);

    /**
     * @brief Delete a Tunstar network adapter
     * @param [in] ifindex Tunstar adapter interface index
     * @return true - if the adapter was successfully removed
     */
    bool deleteAdapter(int ifindex);

    /**
     * @brief Bring a Tunstar network adapter up or down
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] up true - bring adapter up, false - bring adapter down
     * @return true - if the adapter state was successfully changed
     */
    bool setupLink(int ifindex, bool up);

    /**
     * @brief Assign an IPv4 address to a Tunstar adapter.
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] addressBe IPv4 address (big-endian)
     * @param [in] prefixLen Network prefix length
     * @return true - if the address was successfully configured
     */
    bool setAddress(int ifindex, uint32_t addressBe, uint8_t prefixLen);

    /**
     * @brief Set Tunstar adapter MTU
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] mtu MTU value
     * @return true - if the MTU was successfully configured
     */
    bool setMtu(int ifindex, uint32_t mtu);

    /**
     * @brief Add a route to the main routing table
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] networkBe Destination network (big-endian)
     * @param [in] prefixLen Network prefix length
     * @return true - if the route was successfully added
     */
    bool addRoute(int ifindex, uint32_t networkBe, uint8_t prefixLen);

    /**
     * @brief Add a default route to the specified routing table
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] tableId Routing table identifier
     * @return true - if the route was successfully added
     */
    bool addDefaultRoute(int ifindex, uint32_t tableId);

    /**
     * @brief Add or remove a policy routing rule based on fwmark
     * @param [in] fwmark Fwmark value
     * @param [in] tableId Routing table identifier
     * @param [in] add true - add rule, false - remove rule
     * @return true - if the operation was successfully completed
     */
    bool setupFwmarkRule(uint32_t fwmark, uint32_t tableId, bool add);

    /**
     * @brief Add or remove a suppress_prefixlength 0 rule for the main routing table
     * @param [in] add true - add rule, false - remove rule
     * @return true - if the operation was successfully completed
     */
    bool setupSuppressMainRule(bool add);

    /**
     * @brief Get interface index by interface name
     * @param [in] ifName Network interface name
     * @param [out] ifindex Network interface index
     * @return true - if the interface was found
     */
    bool getIfIndex(const std::string& ifName, int& ifindex);

    /**
     * @brief Get network adapter kind by interface index
     * @param [in] ifindex Adapter interface index
     * @param [out] kind Adapter kind
     * @return true - if the adapter kind was successfully retrieved
     */
    bool getAdapterKind(int ifindex, std::string& kind);

    /**
     * @brief Find an unused routing table identifier
     * @param [out] tableId Available routing table identifier
     * @return true - if a free table identifier was found
     */
    bool findFreeTableId(uint32_t& tableId);
};
