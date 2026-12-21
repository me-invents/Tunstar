/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file i_netlink.cpp
 * @brief Base functionality for Netlink communication
 */

#include "i_netlink.h"

#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>


INetlink::INetlink()
{
    socket_ = -1;
}

INetlink::~INetlink()
{
    closeSocket();
}

const std::string& INetlink::getLastErrStr() const
{
    return errStr_;
}

bool INetlink::createSocket(int protocol)
{
    socket_ = socket(AF_NETLINK, SOCK_RAW, protocol);

    if (socket_ < 0)
    {
        vErrStr_ = "Failed to open Netlink socket: " + std::string(std::strerror(errno));
        return false;
    }

    sockaddr_nl local = {0};
    local.nl_family = AF_NETLINK;

    if (bind(socket_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0)
    {
        vErrStr_ = "Failed to bind Netlink socket: " + std::string(std::strerror(errno));
        closeSocket();
        return false;
    }

    return true;
}

void INetlink::closeSocket()
{
    if (socket_ >= 0)
    {
        ::close(socket_);
        socket_ = -1;
    }
}

bool INetlink::sendMsg(const void* buf, size_t len)
{
    struct sockaddr_nl address = {0};
    address.nl_family = AF_NETLINK;

    ssize_t bytesSent = sendto(
        socket_, buf, len, 0,
        reinterpret_cast<struct sockaddr*>(&address), sizeof(address));

    if (bytesSent < 0)
    {
        vErrStr_ = "Failed to send Netlink message: " + std::string(std::strerror(errno));
        return false;
    }

    return true;
}

bool INetlink::recvMsg(void* buf, size_t maxLen, size_t* recvLen)
{
    auto bytesRecv = recv(socket_, buf, maxLen, 0);

    if (bytesRecv < 0)
    {
        vErrStr_ = "Failed to receive Netlink message: " + std::string(std::strerror(errno));
        return false;
    }

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);

    // Validate the received Netlink message header
    if (!NLMSG_OK(nlh, static_cast<size_t>(bytesRecv)))
    {
        vErrStr_ = "Failed to receive Netlink message: invalid message header";
        return false;
    }

    if (recvLen)
        *recvLen = static_cast<size_t>(bytesRecv);

    return true;
}

bool INetlink::isErrResponse(const void* buf)
{
    auto* nlh = reinterpret_cast<const nlmsghdr*>(buf);

    if (nlh->nlmsg_type != NLMSG_ERROR)
        return false;

    if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr)))
    {
        vErrStr_ = "Netlink response error: Invalid error message length";
        return true;
    }

    auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(nlh));

    if (err->error == 0)
        return false;

    vErrStr_ = "Netlink response error: " + std::string(std::strerror(-err->error));

    return true;
}

void INetlink::putAttr(char* buf, size_t& offset, __u16 type, const void* data, __u16 len) const
{
    auto* attr = reinterpret_cast<struct nlattr*>(buf + offset);
    attr->nla_len = sizeof(struct nlattr) + len;
    attr->nla_type = type;

    std::memcpy(reinterpret_cast<char*>(attr) + sizeof(struct nlattr), data, len);

    offset += NLA_ALIGN(attr->nla_len);
}
