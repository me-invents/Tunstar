/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file sys_helpers.cpp
 * @brief System helper functions for validation and parsing of system-related parameters
 */

#include "sys_helpers.h"

#include <cctype>
#include <limits>

bool sys_helpers::parseU32Val(const std::string& valStr, uint32_t& val)
{
    if (valStr.empty() || valStr.length() > 10)
        return false;

    for (char ch : valStr)
    {
        if (!std::isdigit(static_cast<unsigned char>(ch)))
            return false;
    }

    uint64_t valU64 = static_cast<uint64_t>(std::stoull(valStr));

    if (valU64 > std::numeric_limits<uint32_t>::max())
        return false;

    val = static_cast<uint32_t>(valU64);

    return true;
}

bool sys_helpers::validateSysCmd(const std::string& cmd)
{
    if (cmd.empty())
        return false;

    // Disallow all non-printable control characters (including \0, \r, \n, \t, ESC, DEL)
    for (unsigned char c : cmd)
    {
        if (c < 32 || c == 127)
            return false;
    }

    // Disallow shell metacharacters and wildcards
    if (cmd.find_first_of("\"'\\|;&><$`*?~(){}#") != std::string::npos)
        return false;

    return true;
}