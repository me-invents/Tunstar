/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file genl.h
 * @brief Generic Netlink client for interaction with the Tunstar kernel module
 */

#pragma once

#include <cstdint>
#include <string>

#include "i_netlink.h"

class Genl : public INetlink
{
public:
    /**
     * @brief Destructor
     */
    ~Genl() override = default;

    /**
     * @brief Open and initialize Generic Netlink communication
     * @return true - if the socket was created and the family ID was resolved
     */
    bool open() override;

    /**
     * @brief Set cryptographic and listening parameters for the specified Tunstar adapter
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] privKey Adapter static private key
     * @param [in] listeningPortBe Adapter listening port (big-endian)
     * @return true - if the parameters were successfully configured
     */
    bool setParams(int ifindex, const std::string& stPrivKey, uint16_t listeningPortBe);

    /**
     * @brief Set fwmark for the specified Tunstar adapter
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] fwmark Fwmark value
     * @return true - if the fwmark was successfully configured
     */
    bool setFwmark(int ifindex, uint32_t fwmark);

    /**
     * @brief Get fwmark of the specified Tunstar adapter
     * @param [in] ifindex Tunstar adapter interface index
     * @param [out] fwmark Fwmark value to store
     * @return true - if the fwmark was successfully configured
     */
    bool getFwmark(int ifindex, uint32_t& fwmark);

    /**
     * @brief Add a peer to the Tunstar adapter
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] stPubKey Peer static public key
     * @param [in] stEndpointIpBe Peer static endpoint IP address (big-endian)
     * @param [in] stEndpointPortBe Peer static endpoint port (big-endian)
     * @param [in] keepalive Keepalive idle delay in seconds
     * @return true - if the peer was successfully added
     */
    bool addPeer(int ifindex,
                 const std::string& stPubKey,
                 uint32_t stEndpointIpBe,
                 uint16_t stEndpointPortBe,
                 uint32_t keepalive);

    /**
     * @brief Add a peer network to the Tunstar adapter
     * @param [in] ifindex Tunstar adapter interface index
     * @param [in] stPubKey Peer static public key
     * @param [in] networkBe Peer network address (big-endian)
     * @param [in] prefixLen Peer network prefix length
     * @return true - if the peer network was successfully added
     */
    bool addPeerNetwork(int ifindex,
                        const std::string& stPubKey,
                        uint32_t networkBe,
                        uint8_t prefixLen);

private:
    /**
     * @brief Resolve Generic Netlink family identifier for the Tunstar family
     * @return true - if the family ID was successfully resolved
     */
    bool resolveFamilyId();

private:
    uint16_t familyId_;
};
