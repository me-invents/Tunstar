/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file dns_setter.h
 * @brief @brief DNS configuration and restoration via /etc/resolv.conf
 */

#pragma once

#include <string>
#include <string_view>
#include <vector>

/**
 * @enum DnsFileType
 * @brief Filesystem entry classification returned by lstat()
 */
enum class DnsFileType
{
    Missing, /**< File or parent directory does not exist */
    Symlink, /**< Symbolic link */
    Regular, /**< Regular file */
    Other,   /**< Other filesystem object (directory, FIFO, socket, device) */
    Error,   /**< Failed to inspect the path */
};

/**
 * @class DnsSetter
 * @brief Manages DNS nameservers in /etc/resolv.conf with backup and immutability support
 */
class DnsSetter
{
public:
    /**
     * @brief Back up the current /etc/resolv.conf, write new nameservers, and lock the file
     * @param [in] dns DNS server addresses to write as nameserver entries
     * @return true - on success
     */
    bool setDns(const std::vector<std::string>& dns);

    /**
     * @brief Restore /etc/resolv.conf from backup if it exists
     * @return true - if restored or no backup is present
     */
    bool restoreDns();

    /**
     * @brief Get the description of the last error
     * @return Error description string
     */
    const std::string& getLastErrStr() const;

private:
    /**
     * @brief Inspect a filesystem path without following symbolic links
     * @param [in] filePath Path to inspect
     * @return Detected entry type
     */
    DnsFileType checkFile(std::string_view filePath);

    /**
     * @brief Toggle the Linux FS_IMMUTABLE_FL attribute on a regular file
     * @param [in] filePath Path to the target file
     * @param [in] isEnabled true to set the immutable flag, false to clear it
     * @return true - on success
     */
    bool setImmutable(std::string_view filePath, bool isEnabled);

    /**
     * @brief Rename or move a file using POSIX rename()
     * @param [in] fromPath Source file path
     * @param [in] toPath Destination file path.
     * @return true - on success
     */
    bool moveFile(std::string_view fromPath, std::string_view toPath);

    /**
     * @brief Write nameserver entries to a temporary file and move it into /etc/resolv.conf
     * @param [in] dns DNS server addresses
     * @return true - on success
     */
    bool writeResolveFile(const std::vector<std::string>& dns);

private:
    std::string errStr_; /**< Last error message */
};
