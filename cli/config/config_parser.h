/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file config_parser.h
 * @brief Configuration file parser
 */

#pragma once

#include <fstream>
#include <string>
#include <vector>

enum class SectionType;
struct RawEntry;

/**
 * @class ConfigParser
 * @brief Configuration file parser
 */
class ConfigParser
{
public:
    /**
     * @brief Retrieve raw data
     * @return Vector of RawEntry records
     */
    const std::vector<RawEntry>& getRawData() const;

    /**
     * @brief Parse the configuration file
     * @param [in] configFpath Configuration file path
     * @return true - on success
     */
    bool parse(const std::string& configFpath);

    /**
     * @brief Get the description of the last error
     * @return Error description string
     */
    const std::string& getLastErrStr() const;

private:
    /**
    * @brief Check whether the current line is a section
    * @return true - if the string contains a section.
    */
    bool checkSection();

    /**
     * @brief Check whether the string is a key or a key-value pair
     * @return true - if the string contains a key or a key-value pair.
     */
    bool checkKey();

    /**
     * @brief Remove whitespace from the ends of the string
     * @param [in, out] str String being processed
     */
    void trimString(std::string& str);

private:
    std::vector<RawEntry> rawData_;

    std::ifstream file_;

    size_t lineNum_;
    SectionType sectionType_;
    std::string line_;

    std::string errStr_;
};
