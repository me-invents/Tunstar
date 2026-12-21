/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file config_data.cpp
 * @brief The single access point for application configuration.
 *        Manages the loading, parsing, validation, and provision of configuration.
 */

#include "config.h"

#include <iostream>
#include <vector>

const Adapter& Config::getAdapter() const
{
    return validator_.getAdapters().begin()->second;
}

const std::map<size_t, Peer>& Config::getPeers() const
{
    return validator_.getPeers();
}

bool Config::prepare(const std::string& configFpath)
{
    if (!parser_.parse(configFpath))
    {
        errStr_ = parser_.getLastErrStr();
        return false;
    }

    if (!validator_.validate(parser_.getRawData()))
    {
        errStr_ = validator_.getLastErrStr();
        return false;
    }

    return true;
}

bool Config::checkHealth(const std::string& configFpath)
{
    if (!parser_.parse(configFpath))
    {
        errStr_ = parser_.getLastErrStr();
        return false;
    }

    bool res = validator_.validate(parser_.getRawData());

    auto& configErrors = validator_.getConfigErrors();

    // Output configuration errors in chronological order
    for (auto& errors : configErrors)
    {
        for (auto i = 0; i < errors.second.size(); ++i)
        {
            std::cout << "  " << errors.second[i] << std::endl;
        }
    }

    // Output the final result
    if (res)
        std::cout << "  Result: configuration is ready" << std::endl;
    else
        std::cout << "  Result: configuration error" << std::endl;

    return true;
}

const std::string& Config::getLastErrStr()
{
    return errStr_;
}
