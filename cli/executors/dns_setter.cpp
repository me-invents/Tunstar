/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file dns_setter.cpp
 * @brief @brief DNS configuration and restoration via /etc/resolv.conf
 */

#include "dns_setter.h"

#include <sys/stat.h>

#include "dns_setter.h"

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

namespace
{
    constexpr std::string_view resolveFilePath = "/etc/resolv.conf";
    constexpr std::string_view backupFilePath = "/etc/resolv.conf.tunstar.bak";
    constexpr std::string_view tmpResolveFilePath = "/etc/resolv.conf.tunstar.tmp";
}

bool DnsSetter::setDns(const std::vector<std::string>& dns)
{
    DnsFileType resolveType = checkFile(resolveFilePath);

    if ((resolveType != DnsFileType::Regular &&
         resolveType != DnsFileType::Symlink &&
         resolveType != DnsFileType::Missing))
    {
        errStr_ = "[DNS] Configuration failed: " + std::string(resolveFilePath) + " error";
        return false;
    }

    DnsFileType backupType = checkFile(backupFilePath);

    if ((backupType != DnsFileType::Regular &&
         backupType != DnsFileType::Symlink &&
         backupType != DnsFileType::Missing))
    {
        errStr_ = "[DNS] Configuration failed: " + std::string(backupFilePath) + " error";
        return false;
    }

    if (resolveType == DnsFileType::Regular && !setImmutable(resolveFilePath, false))
        return false;

    // Back up resolveFilePath if the backup does not already exist
    if (resolveType != DnsFileType::Missing && backupType == DnsFileType::Missing)
    {
        if (!moveFile(resolveFilePath, backupFilePath))
            return false;
    }

    if (!writeResolveFile(dns))
   {
       // Roll back to the previous state
       std::string savedErr = errStr_;
       restoreDns();
       errStr_ = savedErr;
       return false;
   }

   if (!setImmutable(resolveFilePath, true))
   {
       std::string savedErr = errStr_;

       if (resolveType == DnsFileType::Missing && backupType == DnsFileType::Missing)
           std::remove(std::string(resolveFilePath).c_str());
       else
           restoreDns();

       errStr_ = savedErr;
       return false;
   }

    return true;
}

bool DnsSetter::restoreDns()
{
    DnsFileType backupType = checkFile(backupFilePath);

    if (backupType == DnsFileType::Missing)
        return true;

    if (backupType != DnsFileType::Regular && backupType != DnsFileType::Symlink)
    {
        errStr_ = "[DNS] Restoration failed: " + std::string(backupFilePath) + " error";
        return false;
    }

    DnsFileType resolveType = checkFile(resolveFilePath);

    if (resolveType == DnsFileType::Regular && !setImmutable(resolveFilePath, false))
        return false;

    if (!moveFile(backupFilePath, resolveFilePath))
        return false;

    return true;
}

const std::string& DnsSetter::getLastErrStr() const
{
    return errStr_;
}

DnsFileType DnsSetter::checkFile(std::string_view filePath)
{
    struct stat status{};

    if (::lstat(std::string(filePath).c_str(), &status) != 0)
    {
        if (errno == ENOENT || errno == ENOTDIR)
            return DnsFileType::Missing;

        return DnsFileType::Error;
    }

    if (S_ISLNK(status.st_mode))
        return DnsFileType::Symlink;

    if (!S_ISREG(status.st_mode))
        return DnsFileType::Other;

    return DnsFileType::Regular;
}

bool DnsSetter::setImmutable(std::string_view filePath, bool isEnabled)
{
    const int fd = open(std::string(filePath).c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

    if (fd < 0)
    {
        errStr_ = "[DNS] Configuration (restoration) failed: open " +
                      std::string(filePath) +
                      " error: " +
                      std::strerror(errno);

        return false;
    }

    unsigned long flags = 0;

    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) != 0)
    {
        errStr_ = "[DNS] Configuration (restoration) failed: get flags " +
                      std::string(filePath) +
                      " error: " +
                      std::strerror(errno);

        close(fd);

        return false;
    }

    if (isEnabled)
        flags |= FS_IMMUTABLE_FL;
    else
        flags &= ~FS_IMMUTABLE_FL;

    if (ioctl(fd, FS_IOC_SETFLAGS, &flags) != 0)
    {
        errStr_ = "[DNS] Configuration (restoration) failed: set flags " +
                      std::string(filePath) +
                      " error: " +
                      std::strerror(errno);

        close(fd);

        return false;
    }

    close(fd);

    return true;
}

bool DnsSetter::moveFile(std::string_view fromPath, std::string_view toPath)
{
    int res = rename(std::string(fromPath).c_str(), std::string(toPath).c_str());

    if (res != 0)
    {
        errStr_ = "[DNS] Configuration (restoration) failed: move " +
                      std::string(fromPath) +
                      " to " +
                      std::string(toPath) +
                      " error: " +
                      std::string(std::strerror(errno));

        return false;
    }

    return true;
}

bool DnsSetter::writeResolveFile(const std::vector<std::string>& dns)
{
    std::ofstream tmpResolveFile(std::string(tmpResolveFilePath), std::ios::trunc);

    if (!tmpResolveFile.is_open())
    {
        errStr_ = "[DNS] Configuration failed: open " + std::string(tmpResolveFilePath) + " error";
        return false;
    }

    for (const auto& dnsAddress : dns)
    {
        tmpResolveFile << "nameserver " << dnsAddress << '\n';
    }

    tmpResolveFile.close();

    if (!tmpResolveFile.good())
    {
        errStr_ = "[DNS] Configuration failed: write " + std::string(tmpResolveFilePath) + " error";

        std::remove(std::string(tmpResolveFilePath).c_str());

        return false;
    }

    if (!moveFile(tmpResolveFilePath, resolveFilePath))
    {
        std::remove(std::string(tmpResolveFilePath).c_str());
        return false;
    }

    return true;
}
