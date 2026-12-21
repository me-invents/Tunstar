/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file work_modes.cpp
 * @brief Application operating modes
 */

#include "work_modes.h"

#include <map>
#include <string>

#include "cmd_line.h"
#include "cmd_runner.h"
#include "crypto.h"
#include "dns_setter.h"
#include "net_helpers.h"

namespace
{
const std::map <WorkMode, std::string> modeMsgs = {
    {WorkMode::KeysGenerate, "Generating X25519 key pair (Base64 of 32 bits):"},
    {WorkMode::HealthCheck, "Checking configuration health:"},
    {WorkMode::OpenAdapter, "Creating and configuring Tunstar adapter:"},
    {WorkMode::CloseAdapter, "Removing Tunstar adapter:"},
    {WorkMode::RestoreDns, "Restoring DNS configuration:"},
    {WorkMode::SetFwmark, "Setting fwmark for Tunstar adapter:"},
    {WorkMode::ResetFwmark, "Resetting fwmark for Tunstar adapter:"}};

} // namespace

const std::string& work_modes::getModeMsg(WorkMode workMode)
{
    return modeMsgs.at(workMode);
}

bool work_modes::generateKeys()
{
    Crypto crypto;

    std::string privKey;
    std::string pubKey;

    if (!crypto.keygen(privKey, pubKey))
    {
        cmd_line::showMsg(crypto.getLastErrStr());
        return false;
    }

    cmd_line::showMsg("  Private key: " + privKey);
    cmd_line::showMsg("  Public key:  " + pubKey);

    return true;
}

bool work_modes::checkHealth(const std::string& configFpath)
{
    Config config;

    if (!config.checkHealth(configFpath))
    {
        cmd_line::showMsg(config.getLastErrStr());
        return false;
    }

    return true;
}

bool work_modes::createAdapter(Config& config, Rtnl& rtnl, Genl& genl, int &ifindex)
{
    auto& adapter = config.getAdapter();

    if (rtnl.getIfIndex(adapter.adapterName, ifindex))
    {
        cmd_line::showMsg("[Arg] The specified adapter already exists");
        return false;
    }

    // Create adapter
    if (!rtnl.createAdapter(adapter.adapterName) ||
        !rtnl.getIfIndex(adapter.adapterName, ifindex))
    {
        cmd_line::showMsg(rtnl.getLastErrStr());
        return false;
    }

    // Set static private key and listening port, public key will be automatically calculated in driver
    if (!genl.setParams(ifindex, adapter.privKey, adapter.listeningPortBe))
    {
        cmd_line::showMsg(genl.getLastErrStr());

        if (!rtnl.deleteAdapter(ifindex))
            cmd_line::showMsg(rtnl.getLastErrStr());

        return false;
    }

    auto& peers = config.getPeers();

    // Add peers and peers' networks
    for (auto& [_, peer] : peers)
    {
        if (!genl.addPeer(ifindex,
                          peer.pubKey,
                          peer.endpointIpBe,
                          peer.endpointPortBe,
                          peer.keepalive))
        {
            cmd_line::showMsg(genl.getLastErrStr());

            if (!rtnl.deleteAdapter(ifindex))
                cmd_line::showMsg(rtnl.getLastErrStr());

            return false;
        }

        for (auto& network : peer.networks)
        {
            if (!genl.addPeerNetwork(ifindex,
                                     peer.pubKey,
                                     network.networkBe,
                                     network.prefixLen))
            {
                cmd_line::showMsg(genl.getLastErrStr());

                if (!rtnl.deleteAdapter(ifindex))
                    cmd_line::showMsg(rtnl.getLastErrStr());

                return false;
            }
        }
    }

    cmd_line::showMsg("  Adapter has been created");

    return true;
}

bool work_modes::closeAdapter(Config& config, Rtnl& rtnl, Genl& genl, uint32_t& fwmark)
{
    auto& adapter = config.getAdapter();

    int ifindex;
    std::string kind;

    if (!rtnl.getIfIndex(adapter.adapterName, ifindex) ||
        !rtnl.getAdapterKind(ifindex, kind))
    {
        cmd_line::showMsg(rtnl.getLastErrStr());
        return false;
    }

    if (kind != rtnl.tunstarKind())
    {
        cmd_line::showMsg("[Arg] The specified adapter is not a Tunstar adapter");
        return false;
    }

    fwmark = 0;

    if (!genl.getFwmark(ifindex, fwmark))
    {
        cmd_line::showMsg(genl.getLastErrStr());
        return false;
    }

    if (!rtnl.deleteAdapter(ifindex))
    {
        cmd_line::showMsg(rtnl.getLastErrStr());
        return false;
    }

    cmd_line::showMsg("  Adapter has been closed");

    return true;
}

bool work_modes::setAddressAndMtu(Config& config, Rtnl& rtnl, int ifindex)
{
    auto& adapter = config.getAdapter();

    if (adapter.createOnly)
    {
        cmd_line::showMsg("  Address and MTU setup are disabled in configuration");
        return true;
    }

    if ((!rtnl.setAddress(ifindex, adapter.addressBe, adapter.prefixLen)) ||
        (adapter.status.hasMtu && !rtnl.setMtu(ifindex, adapter.mtu)))
    {
        cmd_line::showMsg(rtnl.getLastErrStr());

        if (!rtnl.deleteAdapter(ifindex))
            cmd_line::showMsg(rtnl.getLastErrStr());

        return false;
    }

    cmd_line::showMsg("  Address and MTU have been set");

    return true;
}

bool work_modes::setDns(Config& config, Rtnl& rtnl, int ifindex)
{
    auto& adapter = config.getAdapter();

    if (adapter.createOnly)
    {
        cmd_line::showMsg("  DNS setup is disabled in configuration");
        return true;
    }

    if (!adapter.status.hasDns)
    {
        cmd_line::showMsg("  DNS setup is not provided in configuration");
        return true;
    }

    DnsSetter dnsSetter;

    if (!dnsSetter.setDns(adapter.dns))
    {
        cmd_line::showMsg(dnsSetter.getLastErrStr());

        if (!rtnl.deleteAdapter(ifindex))
            cmd_line::showMsg(rtnl.getLastErrStr());

        return false;
    }

    cmd_line::showMsg("  DNS has been configured");

    return true;
}

bool work_modes::restoreDns(Config& config)
{
    auto& adapter = config.getAdapter();

    if (adapter.createOnly)
    {
        cmd_line::showMsg("  DNS setup is disabled in configuration");
        return true;
    }

    if (!adapter.status.hasDns)
    {
        cmd_line::showMsg("  DNS setup is not provided in configuration");
        return true;
    }

    if (!restoreDns())
        return false;

    cmd_line::showMsg("  DNS restoration has been provided");

    return true;
}

bool work_modes::restoreDns(bool standAloneMode)
{
    DnsSetter dnsSetter;

    if (!dnsSetter.restoreDns())
    {
        cmd_line::showMsg(dnsSetter.getLastErrStr());
        return false;
    }

    if (standAloneMode)
        cmd_line::showMsg("  DNS restoration has been provided");

    return true;
}

bool work_modes::bringAdapterUp(Config& config, Rtnl& rtnl, int ifindex)
{
    auto& adapter = config.getAdapter();

    if (adapter.createOnly)
    {
        cmd_line::showMsg("  Bringing adapter up is disabled in configuration");
        return true;
    }

    if (!rtnl.setupLink(ifindex, true))
    {
        cmd_line::showMsg(rtnl.getLastErrStr());

        if (adapter.status.hasDns)
            restoreDns();

        if (!rtnl.deleteAdapter(ifindex))
            cmd_line::showMsg(rtnl.getLastErrStr());

        return false;
    }

    cmd_line::showMsg("  Adapter has been brought up");

    return true;
}

bool work_modes::setRoutesAndRules(Config& config, Rtnl& rtnl, Genl& genl, int ifindex)
{
    auto& adapter = config.getAdapter();

    if (adapter.createOnly)
    {
        cmd_line::showMsg("  Routing setup is disabled in configuration");
        return true;
    }

    auto& peers = config.getPeers();

    uint32_t adapterNetworkBe =
        net_helpers::getNetworkFromIp(adapter.addressBe, adapter.prefixLen);

    // fwmark == tableId
    uint32_t tableId = 0;
    bool fwmarkRuleAdded = false;

    bool ok = true;

    // Default route (special table)
    // (only one peer with only one network with a prefixLen == 0 is possible in this case;
    // otherwise, there would be overlaps, the absence of which has been verified)
    if (peers.begin()->second.networks[0].prefixLen == 0)
    {
        if (!rtnl.findFreeTableId(tableId) ||
            !rtnl.addDefaultRoute(ifindex, tableId) ||
            !rtnl.setupFwmarkRule(tableId, tableId, true))
        {
            cmd_line::showMsg(rtnl.getLastErrStr());
            ok = false;
        }
        else
        {
            fwmarkRuleAdded = true;
        }

        if (ok && !genl.setFwmark(ifindex, tableId))
        {
            cmd_line::showMsg(genl.getLastErrStr());
            ok = false;
        }

        if (ok && !rtnl.setupSuppressMainRule(true))
        {
            cmd_line::showMsg(rtnl.getLastErrStr());
            ok = false;
        }
    }

    // Main table route
    else
    {
        for (auto& [_, peer] : peers)
        {
            for (auto& network : peer.networks)
            {
                // If the peer's network falls within (or matches) the adapter's subnet, the kernel
                // already created the route: adding an exact match fails in rtnl, while adding a
                // narrower subnet creates a redundant route
                if (network.prefixLen >= adapter.prefixLen &&
                    net_helpers::checkNetworksOverlap(
                        adapterNetworkBe, adapter.prefixLen,
                        network.networkBe, network.prefixLen))
                {
                    continue;
                }

                if (!rtnl.addRoute(ifindex, network.networkBe, network.prefixLen))
                {
                    cmd_line::showMsg(rtnl.getLastErrStr());
                    ok = false;
                    break;
                }
            }

            if (!ok)
                break;
        }
    }

    if (!ok)
    {
        if (fwmarkRuleAdded && !rtnl.setupFwmarkRule(tableId, tableId, false))
            cmd_line::showMsg(rtnl.getLastErrStr());

        if (adapter.status.hasDns)
            restoreDns();

        if (!rtnl.deleteAdapter(ifindex))
            cmd_line::showMsg(rtnl.getLastErrStr());

        return false;
    }

    cmd_line::showMsg("  Routes have been configured");

    return true;
}

bool work_modes::resetRoutingRules(Config& config, Rtnl& rtnl, uint32_t fwmark)
{
    auto& adapter = config.getAdapter();

    if (adapter.createOnly)
    {
        cmd_line::showMsg("  Routing setup is disabled in configuration");
        return true;
    }

    auto& peers = config.getPeers();

    bool ok = true;

    for (auto& [_, peer] : peers)
    {
        // Don't need to remove routes from the Main table manually
        if (!(peer.networks.size() == 1 && peer.networks[0].prefixLen == 0))
            continue;

        if (fwmark == 0)
        {
            cmd_line::showMsg(
                "  Failed to reset routing rules: Unexpected fwmark value (0). "
                "The configuration file may have been modified after the adapter was configured.");

            ok = false;

            break;
        }

        if (!rtnl.setupFwmarkRule(fwmark, fwmark, false) ||
            !rtnl.setupSuppressMainRule(false))
        {
            cmd_line::showMsg(rtnl.getLastErrStr());
            ok = false;
        }

        break;
    }

    if (!ok)
        return false;

    cmd_line::showMsg("  Routes have been removed");

    return true;
}

bool work_modes::runPostUpCmds(Config& config)
{
    auto& adapter = config.getAdapter();

    if (adapter.createOnly)
    {
        cmd_line::showMsg("  Post-up commands are disabled in configuration");
        return true;
    }

    if (adapter.postUpCmds.empty())
    {
        cmd_line::showMsg("  Post-up commands are not provided in configuration");
        return true;
    }

    cmd_line::showMsg("\nRunning post-up commands:");

    CmdRunner cmdRunner;

    for (auto& cmd : adapter.postUpCmds)
    {
        cmd_line::showMsg(cmd);

        if (cmdRunner.runCmd(cmd))
        {
            cmd_line::showMsg("  [Cmd] Success");
        }
        else
        {
            cmd_line::showMsg("  " + cmdRunner.getLastErrStr());
            return false;
        }
    }

    return true;
}

bool work_modes::runPostDownCmds(Config& config)
{
    auto& adapter = config.getAdapter();

    if (adapter.createOnly)
    {
        cmd_line::showMsg("  Post-down commands are disabled in configuration");
        return true;
    }

    if (adapter.postDownCmds.empty())
    {
        cmd_line::showMsg("  Post-down commands are not provided in configuration");
        return true;
    }

    cmd_line::showMsg("\nRunning post-down commands:");

    CmdRunner cmdRunner;

    for (auto& cmd : adapter.postDownCmds)
    {
        cmd_line::showMsg(cmd);

        if (cmdRunner.runCmd(cmd))
        {
            cmd_line::showMsg("  [Cmd] Success");
        }
        else
        {
            cmd_line::showMsg("  " + cmdRunner.getLastErrStr());
            return false;
        }
    }

    return true;
}

bool work_modes::setFwmark(const std::string& adapterName, uint32_t fwmark, Rtnl& rtnl, Genl& genl)
{
    int ifindex;
    std::string kind;

    if (!rtnl.getIfIndex(adapterName, ifindex) ||
        !rtnl.getAdapterKind(ifindex, kind))
    {
        cmd_line::showMsg(rtnl.getLastErrStr());
        return false;
    }

    if (kind != rtnl.tunstarKind())
    {
        cmd_line::showMsg("[Arg] The specified adapter is not a Tunstar adapter");
        return false;
    }

    // For ResetFwmark: fwmark = 0
    if (!genl.setFwmark(ifindex, fwmark))
    {
        cmd_line::showMsg(genl.getLastErrStr());
        return false;
    }

    cmd_line::showMsg("Done");

    return true;
}
