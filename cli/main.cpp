/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file main.cpp
 * @brief Application entry point and general logic
 */

#include <cstdint>
#include <string>

#include "cmd_line.h"
#include "config.h"
#include "genl.h"
#include "rtnl.h"
#include "work_modes.h"

#define RETURN(retcode)        \
    {                          \
        cmd_line::showMsg(""); \
        return (retcode);      \
    }

int main(const int argc, const char* argv[])
{
    WorkMode workMode = WorkMode::Unknown;

    // App message
    cmd_line::showMsg("me-invents Tunstar\n");

    // Check arguments
    if (!cmd_line::checkArgs(argc, argv, workMode))
    {
        cmd_line::showUsage();
        RETURN(1);
    }

    // Work mode message
    cmd_line::showMsg(work_modes::getModeMsg(workMode));

    // Check root
    if (workMode == WorkMode::OpenAdapter ||
        workMode == WorkMode::CloseAdapter ||
        workMode == WorkMode::RestoreDns ||
        workMode == WorkMode::SetFwmark ||
        workMode == WorkMode::ResetFwmark)
    {
        if (!cmd_line::isRoot())
            RETURN(1);
    }

    // Config path
    std::string configFpath = "";

    if (workMode == WorkMode::HealthCheck ||
        workMode == WorkMode::OpenAdapter ||
        workMode == WorkMode::CloseAdapter)
    {
        if (!cmd_line::procConfigFpathArg(argc, argv, configFpath))
            RETURN(1);
    }

    // Config
    Config config;

    if (workMode == WorkMode::OpenAdapter ||
        workMode == WorkMode::CloseAdapter)
    {
        if (!config.prepare(configFpath))
        {
            cmd_line::showMsg(config.getLastErrStr());
            RETURN(1);
        }
    }

    // Rtnl and Genl open
    Rtnl rtnl;
    Genl genl;

    if (workMode == WorkMode::OpenAdapter ||
        workMode == WorkMode::CloseAdapter ||
        workMode == WorkMode::SetFwmark ||
        workMode == WorkMode::ResetFwmark)
    {
        if (!rtnl.open())
        {
            cmd_line::showMsg(rtnl.getLastErrStr());
            RETURN(1);
        }

        if (!genl.open())
        {
            cmd_line::showMsg(genl.getLastErrStr());
            RETURN(1);
        }
    }

    // Work mode
    switch (workMode)
    {
    case WorkMode::KeysGenerate:
    {
        if (!work_modes::generateKeys())
            RETURN(1);

        break;
    }

    case WorkMode::HealthCheck:
    {
        if (!work_modes::checkHealth(configFpath))
            RETURN(1);

        break;
    }

    case WorkMode::OpenAdapter:
    {
        int ifindex = 0;

        if (!work_modes::createAdapter(config, rtnl, genl, ifindex))
            RETURN(1);

        if (!work_modes::setAddressAndMtu(config, rtnl, ifindex))
            RETURN(1);

        if (!work_modes::setDns(config, rtnl, ifindex))
            RETURN(1);

        if (!work_modes::bringAdapterUp(config, rtnl, ifindex))
            RETURN(1);

        if (!work_modes::setRoutesAndRules(config, rtnl, genl, ifindex))
            RETURN(1);

        if (!work_modes::runPostUpCmds(config))
            RETURN(1);

        break;
    }

    case WorkMode::CloseAdapter:
    {
        uint32_t fwmark = 0;

        if (!work_modes::closeAdapter(config, rtnl, genl, fwmark))
            RETURN(1);

        bool ok = true;

        if (!work_modes::restoreDns(config))
           ok = false;

        if (!work_modes::resetRoutingRules(config, rtnl, fwmark))
           ok = false;

        if (!work_modes::runPostDownCmds(config))
           ok = false;

        if (!ok)
           RETURN(1);

        break;
    }

    case WorkMode::RestoreDns:
    {
        if (!work_modes::restoreDns(true))
            RETURN(1);

        break;
    }

    case WorkMode::SetFwmark:
    {
        std::string adapterName = "";
        uint32_t fwmark = 0;

        if (!cmd_line::procSetFwmarkArgs(argc, argv, adapterName, fwmark))
            RETURN(1);

        if (!work_modes::setFwmark(adapterName, fwmark, rtnl, genl))
            RETURN(1);

        break;
    }

    case WorkMode::ResetFwmark:
    {
        std::string adapterName = "";

        if (!cmd_line::procResetFwmarkArgs(argc, argv, adapterName))
            RETURN(1);

        // For ResetFwmark: fwmark = 0
        if (!work_modes::setFwmark(adapterName, 0, rtnl, genl))
            RETURN(1);

        break;
    }

    default:
    {
        RETURN(1);
    }
    }

    RETURN(0);
}
