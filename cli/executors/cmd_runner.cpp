/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file cmd_runner.h
 * @brief External system commands executor
 */

#include "cmd_runner.h"

#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <spanstream>

bool CmdRunner::runCmd(const std::string& cmd)
{
    std::vector<std::string> tokens;

    if (!splitCmd(cmd, tokens) || tokens.empty())
        return false;

    pid_t pid = fork();

    if (pid == -1)
    {
        errStr_ = "[Cmd] Failed to fork process: " + std::string(std::strerror(errno));
        return false;
    }

    // Child process
    if (pid == 0)
    {
        // Open /dev/null to redirect child output
        int devNull = open("/dev/null", O_WRONLY | O_CLOEXEC);

        if (devNull == -1)
            _exit(125);

        // Redirect stdout and stderr to /dev/null
        if (dup2(devNull, STDOUT_FILENO) == -1 ||
            dup2(devNull, STDERR_FILENO) == -1)
        {
            close(devNull);
            _exit(126);
        }

        close(devNull);

        // Build char* array for execvp (must be null-terminated)
        std::vector<char*> args;

        for (auto& token : tokens)
        {
            args.push_back(token.data());
        }

        args.push_back(nullptr);

        // Replace process with target program
        execvp(args[0], args.data());

        // If execvp returns, an error occurred (e.g., command not found)
        _exit(127);
    }

    // Parent process
    int res = 0;

    if (waitpid(pid, &res, 0) == -1)
    {
        errStr_ = "[Cmd] Failed to wait for child process: " + std::string(std::strerror(errno));
        return false;
    }

    if (!WIFEXITED(res))
    {
        errStr_ = "[Cmd] Terminated abnormally (killed by signal)";
        return false;
    }

    if (WEXITSTATUS(res) != 0)
    {
        errStr_ = "[Cmd] Failed with status: " + std::to_string(WEXITSTATUS(res));
        return false;
    }

    return true;
}

const std::string& CmdRunner::getLastErrStr() const
{
    return errStr_;
}

bool CmdRunner::splitCmd(const std::string& cmd, std::vector<std::string>& tokens)
{
    tokens.clear();

    std::ispanstream stream(cmd);
    std::string token;

    while (stream >> token)
    {
        tokens.push_back(std::move(token));
    }

    if (tokens.empty())
    {
        errStr_ = "[Cmd] Empty command";
        return false;
    }

    return true;
}
