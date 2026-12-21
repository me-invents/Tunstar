/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file cmd_line.h
 * @brief Processing command-line arguments
 */

#pragma once

#include <cstdint>
#include <string>

#include "work_modes.h"

namespace cmd_line
{
    /**
     * @brief Checks whether the application is running with root privileges
     * @return true - if the current user has root privileges
     */
    bool isRoot();

   /**
     * @brief Check command-line arguments and determine the operating mode
     * @param [in] argc The number of command-line arguments
     * @param [in] argv The array of command-line arguments
     * @param [out] workMode The determined operating mode of the application
     * @return true - if the arguments are valid
     */
    bool checkArgs(int argc, const char* argv[], WorkMode& workMode);

    /**
     * @brief Retrieves and validates arguments for open or close an adapter
     * @param [in] argc The number of command-line arguments
     * @param [in] argv The array of command-line arguments
     * @param [out] configFpath Configuration file path
     * @return true - if the configuration file path is valid
     */
    bool procConfigFpathArg(int argc, const char* argv[], std::string& configFpath);

    /**
     * @brief Retrieves and validates arguments for setting the fwmark on an adapter
     * @param [in] argc The number of command-line arguments
     * @param [in] argv The array of command-line arguments
     * @param [out] adapterName Adapter name
     * @param [out] fwmark Firewall mark value
     * @return true - if the adapter name and fwmark value are valid
     */
    bool procSetFwmarkArgs(int argc, const char* argv[], std::string& adapterName, uint32_t& fwmark);

    /**
     * @brief Retrieves and validates arguments for resetting the fwmark on an adapter
     * @param [in] argc The number of command-line arguments
     * @param [in] argv The array of command-line arguments
     * @param [out] adapterName Name of the adapter for which the fwmark will be reset
     * @return true - if the adapter name is valid
     */
    bool procResetFwmarkArgs(int argc, const char* argv[], std::string& adapterName);

    /**
     * @brief Show a message
     * @param [in] msg Message to display
     */
    void showMsg(const std::string msg);

    /**
     * @brief Show a hint about command-line parameters
     */
    void showUsage();

} // namespace cmd_line
