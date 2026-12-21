/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file net_helpers.h
 * @brief Network helper functions for validation and parsing of network-related configuration parameters.
 */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace net_helpers
{
    /**
     * @brief Validate the network adapter name
     * @param [in] adapterName Adapter name under validation
     * @return true - if the adapter name is valid
     */
    bool validateAdapterName(const std::string& adapterName);

    /**
     * @brief Get the network address from an IPv4 address
     * @param [in] ipBe IPv4 address in network byte order (big-endian)
     * @param [in] prefixLen Network prefix length
     * @return Network address in network byte order (big-endian)
     */
    uint32_t getNetworkFromIp(uint32_t ipBe, uint8_t prefixLen);

    /**
     * @brief Validate that an IPv4 represents a host address
     * @param [in] addressBe IPv4 address in network byte order (big-endian)
     * @param [in] prefixLen Network prefix length
     * @return true - if the address is a valid host address for the specified subnet
     */
    bool validateAddress(uint32_t addressBe, uint8_t prefixLen);

    /**
     * @brief Validate that an IPv4 represents a network address.
     * @param [in] networkBe IPv4 address in network byte order (big-endian)
     * @param [in] prefixLen Network prefix length
     * @return true - if the address is a valid network address for the specified subnet
     */
    bool validateNetwork(uint32_t networkBe, uint8_t prefixLen);

    /**
     * @brief Parse and validate a port number
     * @param [in] portStr Port number as a string
     * @param [out] portBe Parsed port in network byte order (big-endian)
     * @return true - if the port number is valid and has been successfully parsed
     */
    bool parsePort(const std::string& portStr, uint16_t& portBe);

    /**
     * @brief Parse and validate an IPv4 CIDR string
     * @param [in] cidr CIDR string in the form "IPv4/prefix_len"
     * @param [out] ipBe Parsed IPv4 address in network byte order (big-endian)
     * @param [out] prefixLen Parsed prefix length
     * @return true - if the CIDR string is valid and has been successfully parsed
     */
    bool parseCidr(const std::string& cidr, uint32_t& ipBe, uint8_t& prefixLen);

    /**
     * @brief Parse and validate DNS string
     * @param [in] dnsStr DNS string in the form "xxx.xxx.xxx.xxx" or "xxx.xxx.xxx.xxx, ..."
     * @param [out] dns Parsed and validated IPv4 DNS addresses
     * @return true - if the DNS string is valid and has been successfully parsed
     */
    bool parseDns(const std::string& dnsStr, std::vector<std::string>& dns);

    /**
     * @brief Parse and validate an IPv4 endpoint string
     * @param [in] endpoint Endpoint string in the form "IPv4:port"
     * @param [out] ipBe Parsed IPv4 address in network byte order (big-endian)
     * @param [out] portBe Parsed port in network byte order (big-endian)
     * @return true - if the endpoint string is valid and has been successfully parsed
     */
    bool parseEndpoint(const std::string& endpoint, uint32_t& ipBe, uint16_t& portBe);

    /**
     * @brief Check whether two IPv4 networks overlap
     * @param [in] networkBe1 First network address in network byte order (big-endian)
     * @param [in] prefixLen1 Prefix length of the first network
     * @param [in] networkBe2 Second network address in network byte order (big-endian)
     * @param [in] prefixLen2 Prefix length of the second network
     * @return true - if the networks overlap (have at least one common address)
     */
    bool checkNetworksOverlap(uint32_t networkBe1, uint8_t prefixLen1,
                              uint32_t networkBe2, uint8_t prefixLen2);

} // namespace net_helpers
