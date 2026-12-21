/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file config_parser.cpp
 * @brief Configuration file parser
 */

#include "config_parser.h"

#include "config_validator.h"

namespace
{
    constexpr char sectionBegin = '[';
    constexpr char sectionEnd = ']';

    constexpr std::string_view adapterSection = "~";
    constexpr std::string_view peerSection = "peer";

    constexpr char delimiter = ':';

    constexpr std::string_view whitespace = " \t\n\r\f\v";
}

const std::vector<RawEntry>& ConfigParser::getRawData() const
{
    return rawData_;
}

bool ConfigParser::parse(const std::string& configFpath)
{
    rawData_.clear();

    file_.open(std::string(configFpath));

    if (!file_.is_open())
    {
        errStr_ = "[Config] Failed to open configuration file";
        return false;
    }

    lineNum_ = 1;
    sectionType_ = SectionType::UnknownSection;
    line_ = "";

    for (; ; ++lineNum_)
    {
        if (!std::getline(file_, line_))
            break;

        trimString(line_);

        if (line_.empty())
            continue;

        if (!checkSection() && !checkKey())
        {
            rawData_.emplace_back(
                lineNum_,
                sectionType_,
                "",
                "",
                RawType::RawUnknown);
        }
    }

    file_.close();

    return true;
}

const std::string& ConfigParser::getLastErrStr() const
{
    return errStr_;
}

bool ConfigParser::checkSection()
{
    if (line_.front() != sectionBegin || line_.back() != sectionEnd)
        return false;

    std::string section;
    section.assign(line_.begin() + 1, line_.end() - 1);

    if (section == adapterSection)
        sectionType_ = SectionType::AdapterSection;
    else if (section == peerSection)
        sectionType_ = SectionType::PeerSection;
    else
        sectionType_ = SectionType::UnknownSection;

    rawData_.emplace_back(
        lineNum_,
        sectionType_,
        "",
        "",
        RawType::RawSection);

    return true;
}

bool ConfigParser::checkKey()
{
    size_t pos = line_.find(delimiter);

    if (pos == std::string::npos)
        return false;

    std::string key = line_.substr(0, pos);

    std::string value = line_.substr(pos + 1);
    trimString(value);

    rawData_.emplace_back(
        lineNum_,
        sectionType_,
        key,
        value,
        RawType::RawKeyValue);

    return true;
}

void ConfigParser::trimString(std::string& str)
{
    size_t end = str.find_last_not_of(whitespace);

    if (end != std::string::npos)
    {
        str.erase(end + 1);
    }
    else
    {
        str.clear();
        return;
    }

    size_t start = str.find_first_not_of(whitespace);

    if (start != std::string::npos)
    {
        str.erase(0, start);
    }
}
