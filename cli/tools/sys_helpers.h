/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file sys_helpers.h
 * @brief System helper functions for validation and parsing of system-related parameters
 */

#pragma once

#include <cstdint>
#include <string>

namespace sys_helpers
{
    /**
     * @brief Parse and validate unsigned 32 bit value
     * @param [in] valStr Value as a string
     * @param [out] val Parsed value
     * @return true - if the value is valid and has been successfully parsed
     */
    bool parseU32Val(const std::string& valStr, uint32_t& val);

    /**
     * @brief Validate a system command string
     * @param [in] cmd System command string under validation
     * @return true - if the command string is valid
     */
    bool validateSysCmd(const std::string& cmd);

} // namespace sys_helpers
