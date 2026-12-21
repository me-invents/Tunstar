/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file net_helpers.cpp
 * @brief Network helper functions for validation and parsing of network-related configuration parameters.
 */

#include "net_helpers.h"

#include <arpa/inet.h>

#include <linux/if.h>

#include <algorithm>
#include <cctype>
#include <cstddef>

bool net_helpers::validateAdapterName(const std::string& adapterName)
{
    if (adapterName.empty() || adapterName.length() > IFNAMSIZ - 1)
    {
        return false;
    }
    else
    {
        // A slightly stricter restriction on the adapter name than in the OS
        bool hasNonDot = false;

        for (auto ch : adapterName)
        {
            if (!(ch >= '0' && ch <= '9') &&
                !(ch >= 'A' && ch <= 'Z') &&
                !(ch >= 'a' && ch <= 'z') &&
                ch != '_' &&
                ch != '-' &&
                ch != '.')
            {
                return false;
            }

            if (ch != '.')
               hasNonDot = true;
        }

        if (!hasNonDot)
            return false;
    }

    return true;
}

uint32_t net_helpers::getNetworkFromIp(uint32_t ipBe, uint8_t prefixLen)
{
    if (prefixLen == 0)
        return 0;

    if (prefixLen == 32)
        return ipBe;

    uint32_t netMask = htonl(0xFFFFFFFFu << (32 - prefixLen));

    return ipBe & netMask;
}

bool net_helpers::validateAddress(uint32_t addressBe, uint8_t prefixLen)
{
    if (prefixLen == 0)
        return false;

    if (prefixLen == 31)
        return false;

    if (addressBe == 0 || addressBe == INADDR_BROADCAST)
            return false;

    if (prefixLen == 32)
        return true;

    uint32_t hostMask = htonl(0xFFFFFFFFu >> prefixLen);

    uint32_t host = addressBe & hostMask;

    if (host == 0 || host == hostMask)
        return false;

    return true;
}

bool net_helpers::validateNetwork(uint32_t networkBe, uint8_t prefixLen)
{
    if (prefixLen == 31)
        return false;

    if (prefixLen == 32)
        return true;

    if (prefixLen == 0 && networkBe != 0)
        return false;

    uint32_t hostMask = htonl(0xFFFFFFFFu >> prefixLen);

    if ((networkBe & hostMask) != 0)
        return false;

    return true;
}

bool net_helpers::parsePort(const std::string& portStr, uint16_t& portBe)
{
    if (portStr.empty() || portStr.length() > 5)
        return false;

    for (char ch : portStr)
    {
        if (!std::isdigit(static_cast<unsigned char>(ch)))
            return false;
    }

    auto portUL = std::stoul(portStr);

    if (portUL == 0 || portUL > 65535)
        return false;

    portBe = htons(static_cast<uint16_t>(portUL));

    return true;

}

bool net_helpers::parseCidr(const std::string& cidr, uint32_t& ipBe, uint8_t& prefixLen)
{
    auto pos = cidr.find('/');

    if (pos == std::string::npos)
        return false;

    std::string addressStr = cidr.substr(0, pos);

    if (addressStr.empty())
        return false;

    in_addr ipTmp = {0};

    if (inet_pton(AF_INET, addressStr.c_str(), &ipTmp) != 1)
        return false;

    ipBe = ipTmp.s_addr;

    std::string prefixLenStr = cidr.substr(pos + 1);

    if (prefixLenStr.empty() || prefixLenStr.length() > 2)
        return false;

    for (char ch : prefixLenStr)
    {
        if (!std::isdigit(static_cast<unsigned char>(ch)))
            return false;
    }

    prefixLen = static_cast<uint8_t>(std::stoul(prefixLenStr));

    if (prefixLen > 32)
        return false;

    return true;
}

bool net_helpers::parseDns(const std::string& dnsStr, std::vector<std::string>& dns)
{
    dns.clear();

    if (dnsStr.empty())
        return false;

    std::size_t posBegin = 0;

    while (true)
    {
        std::string currDns;

        std::size_t posEnd = dnsStr.find(',', posBegin);

        if (posEnd == std::string::npos)
            currDns = dnsStr.substr(posBegin);
        else
            currDns = dnsStr.substr(posBegin, posEnd - posBegin);

        std::size_t first = currDns.find_first_not_of(' ');

        if (first == std::string::npos)
        {
            dns.clear();
            return false;
        }

        std::size_t last = currDns.find_last_not_of(' ');

        currDns.erase(last + 1);
        currDns.erase(0, first);

        in_addr ipTmp = {0};

        if (inet_pton(AF_INET, currDns.c_str(), &ipTmp) != 1)
        {
            dns.clear();
            return false;
        }

        if (ipTmp.s_addr == 0 || ipTmp.s_addr == INADDR_BROADCAST)
            return false;

        dns.push_back(currDns);

        if (posEnd == std::string::npos)
            break;

        posBegin = posEnd + 1;
    }

    return true;
}

bool net_helpers::parseEndpoint(const std::string& endpoint, uint32_t& ipBe, uint16_t& portBe)
{
    auto pos = endpoint.find(':');

    if (pos == std::string::npos)
        return false;

    std::string addressStr = endpoint.substr(0, pos);

    if (addressStr.empty())
        return false;

    in_addr ipTmp = {0};

    if (inet_pton(AF_INET, addressStr.c_str(), &ipTmp) != 1)
        return false;

    if (ipTmp.s_addr == 0)
        return false;

    ipBe = ipTmp.s_addr;

    std::string portStr = endpoint.substr(pos + 1);

    if (!parsePort(portStr, portBe))
        return false;

    return true;
}

bool net_helpers::checkNetworksOverlap(uint32_t networkBe1, uint8_t prefixLen1,
                                       uint32_t networkBe2, uint8_t prefixLen2)
{
    uint8_t minPrefix = std::min(prefixLen1, prefixLen2);

    // If minPrefix == 0, the networks always overlap
    // (either a /0 network already exists, or a new /0 network is being added)
    if (minPrefix == 0)
        return true;

    uint32_t networkMask = htonl(0xFFFFFFFFu << (32 - minPrefix));

    if ((networkBe1 & networkMask) == (networkBe2 & networkMask))
        return true;

    return false;
}
