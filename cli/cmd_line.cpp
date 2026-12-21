/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file cmd_line.cpp
 * @brief Processing command-line arguments
 */

#include "cmd_line.h"

#include <unistd.h>

#include <filesystem>
#include <iostream>

#include "net_helpers.h"
#include "sys_helpers.h"

bool cmd_line::isRoot()
{
    if (geteuid() != 0)
    {
        showMsg("[App] This command must be run with root privileges");
        return false;
    }

    return true;
}

bool cmd_line::checkArgs(int argc, const char* argv[], WorkMode &workMode)
{
    if (argc < 2)
        return false;

    std::string opt = std::string(argv[1]);

    if (opt == "--keygen")
    {
        if (argc != 2)
            return false;

        workMode = WorkMode::KeysGenerate;

        return true;
    }

    if (opt == "--health")
    {
        if (argc != 3)
            return false;

        workMode = WorkMode::HealthCheck;

        return true;
    }

    if (opt == "--open")
    {
        if (argc != 3)
            return false;

        workMode = WorkMode::OpenAdapter;

        return true;
    }

    if (opt == "--close")
    {
        if (argc != 3)
            return false;

        workMode = WorkMode::CloseAdapter;

        return true;
    }

    if (opt == "--restoredns")
    {
        if (argc != 2)
            return false;

        workMode = WorkMode::RestoreDns;

        return true;
    }

    if (opt == "--setfwmark")
    {
        if (argc != 4)
            return false;

        workMode = WorkMode::SetFwmark;

        return true;
    }

    if (opt == "--resetfwmark")
    {
        if (argc != 3)
            return false;

        workMode = WorkMode::ResetFwmark;

        return true;
    }

    workMode = WorkMode::Unknown;

    return false;
}

bool cmd_line::procConfigFpathArg(int argc, const char* argv[], std::string& configFpath)
{
    configFpath = std::string(argv[2]);

    try
    {
        std::filesystem::path path(configFpath);
        std::filesystem::file_status status = std::filesystem::symlink_status(path);

        if (!std::filesystem::exists(status))
        {
            showMsg("[Arg] Specified configuration file not found");
            return false;
        }

        if (std::filesystem::is_symlink(status))
        {
            showMsg("[Arg] Specified configuration file is a symbolic link");
            return false;
        }

        if (!std::filesystem::is_regular_file(path))
        {
            showMsg("[Arg] Specified path is not a regular file");
            return false;
        }

        auto fSize = std::filesystem::file_size(path);

        if (fSize == 0)
        {
            showMsg("[Arg] Specified file's size is zero");
            return false;
        }
    }
    catch (const std::filesystem::filesystem_error& e)
    {
        showMsg("[Arg] " + std::string(e.what()));
        return false;
    }

    return true;
}

bool cmd_line::procSetFwmarkArgs(int argc, const char* argv[], std::string& adapterName, uint32_t& fwmark)
{
    bool ok = true;

    adapterName = std::string(argv[2]);

    if (!net_helpers::validateAdapterName(adapterName))
    {
        showMsg("[Arg] Incorrect adapter name");
        ok = false;
    }

    std::string fwmarkStr = std::string(argv[3]);

    if (!sys_helpers::parseU32Val(fwmarkStr, fwmark) || fwmark == 0)
    {
        showMsg("[Arg] Incorrect fwmark (usigned 32-bit integer not equal zero is required)");
        ok = false;
    }

    return ok;
}

bool cmd_line::procResetFwmarkArgs(int argc, const char* argv[], std::string& adapterName)
{
    adapterName = std::string(argv[2]);

    if (!net_helpers::validateAdapterName(adapterName))
    {
        showMsg("[Arg] Incorrect adapter name");
        return false;
    }

    return true;
}

void cmd_line::showMsg(const std::string msg)
{
    std::cout << msg << std::endl;
}

void cmd_line::showUsage()
{
    showMsg(
    "Usage: tunstar <command> [arguments]\n"
    "\nCommands:\n"
    "  --keygen                             Generate X25519 security keys\n"
    "  --health <config_file_path>          Check configuration file health\n"
    "  --open <config_file_path>            Create and configure the adapter using the specified configuration file\n"
    "  --close <config_file_path>           Remove the adapter specified by the configuration file\n"
    "  --restoredns                         Restore pre-adapter DNS setting if a backup remains (e.g., after an unclean shutdown)\n"
    "  --setfwmark <adapter_name> <fwmark>  Set the fwmark for the specified adapter\n"
    "  --resetfwmark <adapter_name>         Reset the fwmark for the specified adapter\n"
    "\nNote:\n"
    "  Root privileges are required for all commands except --keygen and --health."
    );
}
