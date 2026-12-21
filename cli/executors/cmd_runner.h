/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file cmd_runner.h
 * @brief External system commands executor
 */

#pragma once

#include <string>
#include <vector>

/**
 * @class CmdRunner
 * @brief Executes external system commands directly without invoking a shell
 */
class CmdRunner
{
public:
    /**
     * @brief Run a system command and suppress its combined standard output and error
     * @param [in] cmd Command string with arguments
     * @return true - if the process completed successfully with exit code 0
     */
    bool runCmd(const std::string& cmd);

    /**
    * @brief Get the description of the last error
    * @return Error description string
    */
    const std::string& getLastErrStr() const;

private:
    /**
     * @brief Split a command string into whitespace-delimited tokens
     * @param [in] cmd Command string to split
     * @param [out] parsedCmd Vector of extracted command and argument tokens
     * @return true - if at least one token was extracted
     */
    bool splitCmd(const std::string& cmd, std::vector<std::string>& parsedCmd);

private:
    std::string errStr_;
};
