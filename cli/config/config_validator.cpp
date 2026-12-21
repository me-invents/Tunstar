/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file config_validator.cpp
 * @brief Configuration validation (after parsing)
 */

#include "config_validator.h"

#include <string_view>
#include <utility>

#include "crypto.h"
#include "net_helpers.h"
#include "sys_helpers.h"

namespace
{
    constexpr std::string_view privKeyKey = "private_key";
    constexpr std::string_view adapterNameKey = "adapter_name";
    constexpr std::string_view addressKey = "address";
    constexpr std::string_view listeningPortKey = "listening_port";
    constexpr std::string_view mtuKey = "mtu";
    constexpr std::string_view dnsKey = "dns";
    constexpr std::string_view createOnlyKey = "create_only";
    constexpr std::string_view postUpKey = "post_up";
    constexpr std::string_view postDownKey = "post_down";
    constexpr std::string_view pubKeyKey = "public_key";
    constexpr std::string_view networkKey = "network";
    constexpr std::string_view endpointKey = "endpoint";
    constexpr std::string_view keepaliveKey = "keepalive_idle_delay";

    constexpr uint16_t minMtuVal = 576;
    constexpr uint16_t maxMtuVal = 1380;
    constexpr int maxDnsCount = 3;
    constexpr uint32_t minKeepaliveVal = 10;
    constexpr uint32_t maxKeepaliveVal = 60;
    constexpr std::string_view createOnlyTrueVal = "true";
    constexpr std::string_view createOnlyFalseVal = "false";
}

const std::map<size_t, Adapter>& ConfigValidator::getAdapters() const
{
    return adapters_;
}

const std::map<size_t, Peer>& ConfigValidator::getPeers() const
{
    return peers_;
}

const std::map<size_t, std::vector<std::string>>& ConfigValidator::getConfigErrors() const
{
    return configErrors_;
}

bool ConfigValidator::validate(const std::vector<RawEntry>& rawData)
{
    adapters_.clear();
    peers_.clear();
    configErrors_.clear();

    for (auto& rawEntry : rawData)
    {
        if (!procSection(rawEntry) &&
            !procPrivKey(rawEntry) &&
            !procAdapterName(rawEntry) &&
            !procAddress(rawEntry) &&
            !procListeningPort(rawEntry) &&
            !procMtu(rawEntry) &&
            !procDns(rawEntry) &&
            !procCreateOnly(rawEntry) &&
            !procPostUp(rawEntry) &&
            !procPostDown(rawEntry) &&
            !procPubKey(rawEntry) &&
            !procNetwork(rawEntry) &&
            !procEndpoint(rawEntry) &&
            !procKeepalive(rawEntry))
        {
            procGarbage(rawEntry);
        }
    }

    finalizeAdapters();
    finalizePeers();

    // Overlapped public keys or networks are forbidden
    std::set<Peer*> overlappedPeers;
    checkPeerPubKeysOverlap(overlappedPeers);
    checkPeerNetworksOverlap(overlappedPeers);

    for (auto peer : overlappedPeers)
    {
        peer->status.isValid = false;
    }

    bool ok = true;

    if (adapters_.size() != 1)
    {
        ok = false;

        if (adapters_.size() == 0)
            appendError(0, "adapter section is not specified");
    }
    else
    {
        auto adapterIt = adapters_.begin();

        if (!adapterIt->second.status.isValid)
            ok = false;
    }

    if (peers_.size() == 0)
    {
        appendError(0, "peer section is not specified");
        ok = false;
    }
    else
    {
        for (auto peerIt = peers_.begin(); peerIt != peers_.end(); ++peerIt)
        {
            if (!peerIt->second.status.isValid)
            {
                ok = false;
                break;
            }
        }
    }

    if (!ok)
    {
        errStr_ = "[Config] Configuration has errors";
        return false;
    }

    return true;
}

const std::string& ConfigValidator::getLastErrStr() const
{
    return errStr_;
}

void ConfigValidator::appendError(size_t lineNum, const std::string& error)
{
    // Use std::map to automatically sort by line number
    configErrors_[lineNum].push_back("line " + std::to_string(lineNum) + ": " + error);
}

void ConfigValidator::finalizeAdapters()
{
    for (auto it = adapters_.begin(); it != adapters_.end(); ++it)
    {
        if (!it->second.status.hasPrivKey)
        {
            appendError(it->first, "adapter has no private key");
            it->second.status.isValid = false;
        }

        if (!it->second.status.hasAdapterName)
        {
            appendError(it->first, "adapter has no name");
            it->second.status.isValid = false;
        }

        if (!it->second.status.hasAddress && !it->second.createOnly)
        {
            appendError(it->first, "adapter has no address");
            it->second.status.isValid = false;
        }

        if (!it->second.status.hasListeningPort)
        {
            appendError(it->first, "adapter has no listening port");
            it->second.status.isValid = false;
        }
    }
}

void ConfigValidator::finalizePeers()
{
    for (auto it = peers_.begin(); it != peers_.end(); ++it)
    {
        if (!it->second.status.hasPubKey)
        {
            appendError(it->first, "peer has no public key");
            it->second.status.isValid = false;
        }

        if (!it->second.status.hasNetwork)
        {
            appendError(it->first, "peer has no network");
            it->second.status.isValid = false;
        }
    }
}

void ConfigValidator::checkPeerPubKeysOverlap(std::set<Peer*>& overlappedPeers)
{
    if (peers_.empty())
        return;

    for (auto it1 = peers_.begin(); std::next(it1) != peers_.end(); ++it1)
    {
        if (!it1->second.status.isValid)
            continue;

        for (auto it2 = std::next(it1); it2 != peers_.end(); ++it2)
        {
            if (!it2->second.status.isValid)
                continue;

            if (it1->second.pubKey == it2->second.pubKey)
            {
                overlappedPeers.insert(&it1->second);
                overlappedPeers.insert(&it2->second);

                appendError(
                    it1->first,
                    "public key is the same as peer at line " + std::to_string(it2->first));

                appendError(
                    it2->first,
                    "public key is the same as peer at line " + std::to_string(it1->first));
            }
        }
    }
}

void ConfigValidator::checkPeerNetworksOverlap(std::set<Peer*>& overlappedPeers)
{
    if (peers_.empty())
        return;

    for (auto it1 = peers_.begin(); it1 != peers_.end(); ++it1)
    {
        if (!it1->second.status.isValid)
            continue;

        const std::vector<Network>& ownNetworks = it1->second.networks;
        bool hasOwnOverlap = false;

        // Check own networks overlap
        for (size_t i = 0; i < ownNetworks.size() && !hasOwnOverlap; ++i)
        {
            for (size_t j = i + 1; j < ownNetworks.size() && !hasOwnOverlap; ++j)
            {
                if (net_helpers::checkNetworksOverlap(
                        ownNetworks[i].networkBe, ownNetworks[i].prefixLen,
                        ownNetworks[j].networkBe, ownNetworks[j].prefixLen))
                {
                    hasOwnOverlap = true;
                }
            }
        }

        if (hasOwnOverlap)
        {
            overlappedPeers.insert(&it1->second);
            appendError(it1->first, "overlapping own networks");
        }

        // Check networks overlap with other peers
        for (auto it2 = std::next(it1); it2 != peers_.end(); ++it2)
        {
            if (!it2->second.status.isValid)
                continue;

            const std::vector<Network>& extNetworks = it2->second.networks;
            bool hasExtOverlap = false;

            for (size_t i = 0; i < ownNetworks.size() && !hasExtOverlap; ++i)
            {
                for (size_t j = 0; j < extNetworks.size() && !hasExtOverlap; ++j)
                {
                    if (net_helpers::checkNetworksOverlap(
                            ownNetworks[i].networkBe, ownNetworks[i].prefixLen,
                            extNetworks[j].networkBe, extNetworks[j].prefixLen))
                    {
                        hasExtOverlap = true;
                    }
                }
            }

            if (hasExtOverlap)
            {
                overlappedPeers.insert(&it1->second);
                overlappedPeers.insert(&it2->second);

                appendError(
                    it1->first,
                    "networks overlap with peer at line " + std::to_string(it2->first));

                appendError(
                    it2->first,
                    "networks overlap with peer at line " + std::to_string(it1->first));
            }
        }
    }
}

bool ConfigValidator::procSection(const RawEntry &rawEntry)
{
    if (rawEntry.rawType != RawType::RawSection)
        return false;

    if (rawEntry.sectionType == SectionType::AdapterSection)
    {
        adapters_[rawEntry.lineNum] = Adapter();

        // Redefinition of the section
        if (adapters_.size() > 1)
        {
            appendError(rawEntry.lineNum, "re-specifying adapter section");

            auto lastIt = adapters_.rbegin();
            lastIt->second.status.isValid = false;

            auto prevIt = std::next(lastIt);
            prevIt->second.status.isValid = false;
        }
    }
    else if (rawEntry.sectionType == SectionType::PeerSection)
    {
        peers_[rawEntry.lineNum] = Peer();
    }
    else
    {
        appendError(rawEntry.lineNum, "wrong section name");
    }

    return true;
}

bool ConfigValidator::procPrivKey(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != privKeyKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "private key is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasPrivKey)
    {
        appendError(rawEntry.lineNum, "re-specifying private key");
        ok = false;
    }

    if (rawEntry.value.length() != Crypto::keyB64Len)
    {
        appendError(rawEntry.lineNum, "wrong private key");
        ok = false;
    }

    lastIt->second.status.hasPrivKey = true;

    if (ok)
        lastIt->second.privKey = rawEntry.value;
    else
        lastIt->second.status.isValid = false;

    return true;
}

bool ConfigValidator::procAdapterName(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != adapterNameKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "adapter name is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasAdapterName)
    {
        appendError(rawEntry.lineNum, "re-specifying adapter name");
        ok = false;
    }

    if (!net_helpers::validateAdapterName(rawEntry.value))
    {
        appendError(rawEntry.lineNum, "wrong adapter name");
        ok = false;
    }

    lastIt->second.status.hasAdapterName = true;

    if (ok)
        lastIt->second.adapterName = rawEntry.value;
    else
        lastIt->second.status.isValid = false;

    return true;
}

bool ConfigValidator::procAddress(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != addressKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "adapter address is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasAddress)
    {
        appendError(rawEntry.lineNum, "re-specifying adapter address");
        ok = false;
    }

    uint32_t vpnAddressBe = 0;
    uint8_t vpnPrefixLen = 0;

    if (!net_helpers::parseCidr(rawEntry.value, vpnAddressBe, vpnPrefixLen) ||
        !net_helpers::validateAddress(vpnAddressBe, vpnPrefixLen))
    {
        appendError(rawEntry.lineNum, "wrong adapter address");
        ok = false;
    }

    lastIt->second.status.hasAddress = true;

    if (ok)
    {
        lastIt->second.addressBe = vpnAddressBe;
        lastIt->second.prefixLen = vpnPrefixLen;
    }
    else
    {
        lastIt->second.status.isValid = false;
    }

    return true;
}

bool ConfigValidator::procListeningPort(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != listeningPortKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "listening port is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasListeningPort)
    {
        appendError(rawEntry.lineNum, "re-specifying listening port");
        ok = false;
    }

    uint16_t listeningPortBe = 0;

    if (!net_helpers::parsePort(rawEntry.value, listeningPortBe))
    {
        appendError(rawEntry.lineNum, "wrong listening port");
        ok = false;
    }

    lastIt->second.status.hasListeningPort = true;

    if (ok)
        lastIt->second.listeningPortBe = listeningPortBe;
    else
        lastIt->second.status.isValid = false;

    return true;
}

bool ConfigValidator::procMtu(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != mtuKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "MTU is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasMtu)
    {
        appendError(rawEntry.lineNum, "re-specifying MTU");
        ok = false;
    }

    uint32_t mtu = 0;

    if (!sys_helpers::parseU32Val(rawEntry.value, mtu) ||
        mtu < minMtuVal ||
        mtu > maxMtuVal)
    {
        appendError(rawEntry.lineNum, "wrong MTU");
        ok = false;
    }

    lastIt->second.status.hasMtu = true;

    if (ok)
        lastIt->second.mtu = mtu;
    else
        lastIt->second.status.isValid = false;

    return true;
}

bool ConfigValidator::procDns(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != dnsKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "DNS is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasDns)
    {
        appendError(rawEntry.lineNum, "re-specifying DNS");
        ok = false;
    }

    std::vector<std::string> dns;

    if (!net_helpers::parseDns(rawEntry.value, dns) ||
        dns.size() > maxDnsCount)
    {
        appendError(rawEntry.lineNum, "wrong DNS");
        ok = false;
    }

    lastIt->second.status.hasDns = true;

    if (ok)
        lastIt->second.dns = std::move(dns);
    else
        lastIt->second.status.isValid = false;

    return true;
}

bool ConfigValidator::procCreateOnly(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != createOnlyKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "create_only entry is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasCreateOnly)
    {
        appendError(rawEntry.lineNum, "re-specifying create_only");
        ok = false;
    }

    if (rawEntry.value != createOnlyTrueVal && rawEntry.value != createOnlyFalseVal)
    {
        appendError(rawEntry.lineNum, "wrong create_only value");
        ok = false;
    }

    lastIt->second.status.hasCreateOnly = true;

    if (ok)
        lastIt->second.createOnly = rawEntry.value == createOnlyTrueVal ? true : false;
    else
        lastIt->second.status.isValid = false;

    return true;
}

bool ConfigValidator::procPostUp(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != postUpKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "post-up command is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (!sys_helpers::validateSysCmd(rawEntry.value))
    {
        appendError(rawEntry.lineNum, "wrong post-up command");
        ok = false;
    }

    lastIt->second.status.hasPostUp = true;

    if (ok)
    {
        lastIt->second.postUpCmds.push_back(rawEntry.value);
    }
    else
    {
        lastIt->second.postUpCmds.clear();
        lastIt->second.status.isValid = false;
    }

    return true;
}

bool ConfigValidator::procPostDown(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != postDownKey)
        return false;

    if (rawEntry.sectionType != SectionType::AdapterSection)
    {
        appendError(
            rawEntry.lineNum,
            "post-down command is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = adapters_.rbegin();

    bool ok = true;

    if (!sys_helpers::validateSysCmd(rawEntry.value))
    {
        appendError(rawEntry.lineNum, "wrong post-down command");
        ok = false;
    }

    lastIt->second.status.hasPostDown = true;

    if (ok)
    {
        lastIt->second.postDownCmds.push_back(rawEntry.value);
    }
    else
    {
        lastIt->second.postDownCmds.clear();
        lastIt->second.status.isValid = false;
    }

    return true;
}

bool ConfigValidator::procPubKey(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != pubKeyKey)
        return false;

    if (rawEntry.sectionType != SectionType::PeerSection)
    {
        appendError(
            rawEntry.lineNum,
            "public key is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = peers_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasPubKey)
    {
        appendError(rawEntry.lineNum, "re-specifying public key");
        ok = false;
    }

    if (rawEntry.value.length() != Crypto::keyB64Len)
    {
        appendError(rawEntry.lineNum, "wrong public key");
        ok = false;
    }

    lastIt->second.status.hasPubKey = true;

    if (ok)
        lastIt->second.pubKey = rawEntry.value;
    else
        lastIt->second.status.isValid = false;

    return true;
}

bool ConfigValidator::procNetwork(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != networkKey)
        return false;

    if (rawEntry.sectionType != SectionType::PeerSection)
    {
        appendError(
            rawEntry.lineNum,
            "peer network is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = peers_.rbegin();

    bool ok = true;

    uint32_t networkBe = 0;
    uint8_t prefixLen = 0;

    if (!net_helpers::parseCidr(rawEntry.value, networkBe, prefixLen) ||
        !net_helpers::validateNetwork(networkBe, prefixLen))
    {
        appendError(rawEntry.lineNum, "wrong peer network");
        ok = false;
    }

    lastIt->second.status.hasNetwork = true;

    if (ok)
        lastIt->second.networks.emplace_back(networkBe, prefixLen);
    else
        lastIt->second.status.isValid = false;

    return true;
}

bool ConfigValidator::procEndpoint(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != endpointKey)
        return false;

    if (rawEntry.sectionType != SectionType::PeerSection)
    {
        appendError(
            rawEntry.lineNum,
            "endpoint is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = peers_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasEndpoint)
    {
        appendError(rawEntry.lineNum, "re-specifying endpoint");
        ok = false;
    }

    uint32_t endpointIpBe = 0;
    uint16_t endpointPortBe = 0;

    if (!net_helpers::parseEndpoint(rawEntry.value, endpointIpBe, endpointPortBe))
    {
        appendError(rawEntry.lineNum, "wrong endpoint");
        ok = false;
    }

    lastIt->second.status.hasEndpoint = true;

    if (ok)
    {
        lastIt->second.endpointIpBe = endpointIpBe;
        lastIt->second.endpointPortBe = endpointPortBe;
    }
    else
    {
        lastIt->second.status.isValid = false;
    }

    return true;
}

bool ConfigValidator::procKeepalive(const RawEntry& rawEntry)
{
    if (rawEntry.rawType != RawType::RawKeyValue || rawEntry.key != keepaliveKey)
        return false;

    if (rawEntry.sectionType != SectionType::PeerSection)
    {
        appendError(
            rawEntry.lineNum,
            "keepalive idle delay is not in the correct section; its validity has not been checked");

        return true;
    }

    auto lastIt = peers_.rbegin();

    bool ok = true;

    if (lastIt->second.status.hasKeepalive)
    {
        appendError(rawEntry.lineNum, "re-specifying keepalive idle delay");
        ok = false;
    }

    uint32_t keepalive = 0;

    if (!sys_helpers::parseU32Val(rawEntry.value, keepalive) ||
        keepalive < minKeepaliveVal ||
        keepalive > maxKeepaliveVal)
    {
        appendError(rawEntry.lineNum, "wrong keepalive idle delay");
        ok = false;
    }

    lastIt->second.status.hasKeepalive = true;

    if (ok)
        lastIt->second.keepalive = keepalive;
    else
        lastIt->second.status.isValid = false;

    return true;
}

void ConfigValidator::procGarbage(const RawEntry& rawEntry)
{
    appendError(rawEntry.lineNum, "garbage");
}
