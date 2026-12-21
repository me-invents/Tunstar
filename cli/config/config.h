/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file config_data.h
 * @brief The single access point for application configuration.
 *        Manages the loading, parsing, validation, and provision of configuration.
 */

#pragma once

#include <map>
#include <string>

#include "config_parser.h"
#include "config_validator.h"

/**
 * @class Config
 * @brief Loads, parses, validates, and provides the configuration.
 */
class Config
{
public:
    /**
     * @brief Constructor
     */
    Config() = default;

    /**
     * @brief Destructor
     */
    ~Config() = default;

    // Assignment and transfer are prohibited
    Config(const Config& other) = delete;
    Config& operator=(const Config& other) = delete;
    Config(Config&& other) = delete;
    Config& operator=(Config&& other) = delete;

    /**
     * @brief Obtain the adapter configuration
     * @note  This method must be called only after a successful call to prepare().
     *        Calling this method when prepare() has returned false results in UB.
     * @return Adapter configuration.
     */
    const Adapter& getAdapter() const;

    /**
     * @brief Obtain the peers' configuration
     * @return Peers' configuration
     */
    const std::map<size_t, Peer>& getPeers() const;

    /**
     * @brief Load, parse and validate the configuration
     * @param [in] configFpath Configuration file path
     * @return true - if the configuration is valid and ready for use
     */
    bool prepare(const std::string& configFpath);

    /**
    * @brief Perform a check of the configuration's correctness
    * @param [in] configFpath Configuration file path
    * @return true - if the check was performed
    */
    bool checkHealth(const std::string& configFpath);

    /**
     * @brief Get the description of the last error
     * @return Error description string
     */
    const std::string& getLastErrStr();

private:
    ConfigParser parser_;
    ConfigValidator validator_;

    std::string errStr_;
};
