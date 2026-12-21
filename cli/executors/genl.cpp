/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file genl.cpp
 * @brief Generic Netlink client for interaction with the Tunstar kernel module
 */

#include "genl.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/genetlink.h>

#include <cstring>

namespace
{
    constexpr __u8 genlVersion = 1;
    constexpr char familyName[] = "tunstar";

    enum
    {
        TUNSTAR_CMD_UNSPEC,
        TUNSTAR_CMD_SET_PARAMS,
        TUNSTAR_CMD_SET_FWMARK,
        TUNSTAR_CMD_GET_FWMARK,
        TUNSTAR_CMD_ADD_PEER,
        TUNSTAR_CMD_ADD_PEER_NETWORK,
        __TUNSTAR_CMD_MAX,
    };

    enum
    {
        TUNSTAR_ATTR_UNSPEC,
        TUNSTAR_ATTR_IFINDEX,
        TUNSTAR_ATTR_ST_KEY,
        TUNSTAR_ATTR_LISTENING_PORT,
        TUNSTAR_ATTR_FWMARK,
        TUNSTAR_ATTR_NETWORK,
        TUNSTAR_ATTR_PREFIX_LEN,
        TUNSTAR_ATTR_ST_ENDPOINT_IP,
        TUNSTAR_ATTR_ST_ENDPOINT_PORT,
        TUNSTAR_ATTR_KEEPALIVE,
        __TUNSTAR_ATTR_MAX
    };
}

bool Genl::open()
{
    if (!createSocket(NETLINK_GENERIC))
    {
        errStr_ = "[Genl] Failed to open Netlink channel: " + vErrStr_;
        return false;
    }

    if (!resolveFamilyId())
    {
        closeSocket();
        errStr_ = "[Genl] Failed to open Netlink channel: " + vErrStr_;
        return false;
    }

    return true;
}

bool Genl::setParams(int ifindex, const std::string& stPrivKey, uint16_t listeningPortBe)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = familyId_;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    auto* genl = reinterpret_cast<struct genlmsghdr*>(NLMSG_DATA(nlh));
    genl->cmd = TUNSTAR_CMD_SET_PARAMS;
    genl->version = genlVersion;

    size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;

    putAttr(buf, offset, TUNSTAR_ATTR_IFINDEX, &ifindex, sizeof(ifindex));
    putAttr(buf, offset, TUNSTAR_ATTR_ST_KEY, stPrivKey.c_str(), stPrivKey.length() + 1);
    putAttr(buf, offset, TUNSTAR_ATTR_LISTENING_PORT, &listeningPortBe, sizeof(listeningPortBe));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Genl] Failed to set cryptographic and listening parameters: " + vErrStr_;
        return false;
    }

    return true;

}

bool Genl::setFwmark(int ifindex, uint32_t fwmark)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = familyId_;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    auto* genl = reinterpret_cast<struct genlmsghdr*>(NLMSG_DATA(nlh));
    genl->cmd = TUNSTAR_CMD_SET_FWMARK;
    genl->version = genlVersion;

    size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;

    putAttr(buf, offset, TUNSTAR_ATTR_IFINDEX, &ifindex, sizeof(ifindex));
    putAttr(buf, offset, TUNSTAR_ATTR_FWMARK, &fwmark, sizeof(fwmark));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Genl] Failed to set fwmark: " + vErrStr_;
        return false;
    }

    return true;
}

bool Genl::getFwmark(int ifindex, uint32_t& fwmark)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = familyId_;
    nlh->nlmsg_flags = NLM_F_REQUEST;

    auto* genl = reinterpret_cast<struct genlmsghdr*>(NLMSG_DATA(nlh));
    genl->cmd = TUNSTAR_CMD_GET_FWMARK;
    genl->version = genlVersion;

    size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;

    putAttr(buf, offset, TUNSTAR_ATTR_IFINDEX, &ifindex, sizeof(ifindex));

    nlh->nlmsg_len = offset;

    size_t bytesRecv = 0;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf), &bytesRecv) || isErrResponse(buf))
    {
        errStr_ = "[Genl] Failed to get fwmark: " + vErrStr_;
        return false;
    }

    nlh = reinterpret_cast<struct nlmsghdr*>(buf);

    const size_t totalHdrLen = NLMSG_HDRLEN + GENL_HDRLEN;

    if (bytesRecv < totalHdrLen ||
        nlh->nlmsg_len < totalHdrLen ||
        nlh->nlmsg_len > bytesRecv)
    {
        errStr_ = "[Genl] Failed to get fwmark: Malformed or truncated Netlink message";
        return false;
    }

    genl = reinterpret_cast<struct genlmsghdr*>(NLMSG_DATA(nlh));

    size_t rest = nlh->nlmsg_len - totalHdrLen;

    auto* attr = reinterpret_cast<struct nlattr*>(
        reinterpret_cast<char*>(genl) + GENL_HDRLEN);

    while (rest >= sizeof(struct nlattr))
    {
        if (attr->nla_len < sizeof(struct nlattr) || attr->nla_len > rest)
        {
            errStr_ = "[Genl] Failed to get fwmark: Malformed Netlink attribute length";
            return false;
        }

        if (attr->nla_type == TUNSTAR_ATTR_FWMARK)
        {
            if (attr->nla_len <
                    static_cast<__u16>(sizeof(struct nlattr) + sizeof(fwmark)))
            {
                errStr_ = "[Genl] Failed to get fwmark: Unexpected payload size for fwmark attribute";
                return false;
            }

            std::memcpy(&fwmark, reinterpret_cast<char*>(attr) + sizeof(struct nlattr), sizeof(fwmark));

            return true;
        }

        const size_t step = NLA_ALIGN(attr->nla_len);

        if (rest > step)
        {
            rest -= step;
            attr = reinterpret_cast<struct nlattr*>(reinterpret_cast<char*>(attr) + step);
            continue;
        }

        break;
    }

    errStr_ = "[Genl] Failed to get fwmark: Attribute fwmark is missing in kernel response";

    return false;
}

bool Genl::addPeer(int ifindex,
                   const std::string& stPubKey,
                   uint32_t stEndpointIpBe,
                   uint16_t stEndpointPortBe,
                   uint32_t keepalive)

{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = familyId_;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    auto* genl = reinterpret_cast<struct genlmsghdr*>(NLMSG_DATA(nlh));
    genl->cmd = TUNSTAR_CMD_ADD_PEER;
    genl->version = genlVersion;

    size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;

    putAttr(buf, offset, TUNSTAR_ATTR_IFINDEX, &ifindex, sizeof(ifindex));
    putAttr(buf, offset, TUNSTAR_ATTR_ST_KEY, stPubKey.c_str(), stPubKey.length() + 1);
    putAttr(buf, offset, TUNSTAR_ATTR_ST_ENDPOINT_IP, &stEndpointIpBe, sizeof(stEndpointIpBe));
    putAttr(buf, offset, TUNSTAR_ATTR_ST_ENDPOINT_PORT, &stEndpointPortBe, sizeof(stEndpointPortBe));
    putAttr(buf, offset, TUNSTAR_ATTR_KEEPALIVE, &keepalive, sizeof(keepalive));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Genl] Failed to add peer: " + vErrStr_;
        return false;
    }

    return true;
}

bool Genl::addPeerNetwork(int ifindex,
                          const std::string& stPubKey,
                          uint32_t networkBe,
                          uint8_t prefixLen)

{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = familyId_;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    auto* genl = reinterpret_cast<struct genlmsghdr*>(NLMSG_DATA(nlh));
    genl->cmd = TUNSTAR_CMD_ADD_PEER_NETWORK;
    genl->version = genlVersion;

    size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;

    putAttr(buf, offset, TUNSTAR_ATTR_IFINDEX, &ifindex, sizeof(ifindex));
    putAttr(buf, offset, TUNSTAR_ATTR_ST_KEY, stPubKey.c_str(), stPubKey.length() + 1);
    putAttr(buf, offset, TUNSTAR_ATTR_NETWORK, &networkBe, sizeof(networkBe));
    putAttr(buf, offset, TUNSTAR_ATTR_PREFIX_LEN, &prefixLen, sizeof(prefixLen));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Genl] Failed to add peer network: " + vErrStr_;
        return false;
    }

    return true;
}

bool Genl::resolveFamilyId()
{
    char buf[4096] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = GENL_ID_CTRL;
    nlh->nlmsg_flags = NLM_F_REQUEST;

    auto* genl = reinterpret_cast<struct genlmsghdr*>(NLMSG_DATA(nlh));
    genl->cmd = CTRL_CMD_GETFAMILY;
    genl->version = genlVersion;

    size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;

    putAttr(buf, offset, CTRL_ATTR_FAMILY_NAME, familyName, sizeof(familyName));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len))
        return false;

    size_t bytesRecv = 0;

    if (!recvMsg(buf, sizeof(buf), &bytesRecv) || isErrResponse(buf))
        return false;

    nlh = reinterpret_cast<struct nlmsghdr*>(buf);

    size_t totalHdrLen = NLMSG_HDRLEN + GENL_HDRLEN;

    if (bytesRecv < totalHdrLen ||
        nlh->nlmsg_len < totalHdrLen ||
        nlh->nlmsg_len > bytesRecv)
    {
        vErrStr_ = "[Genl] Failed to resolve family ID: Malformed or truncated Netlink message";
        return false;
    }

    genl = reinterpret_cast<struct genlmsghdr*>(NLMSG_DATA(nlh));

    size_t rest = nlh->nlmsg_len - totalHdrLen;

    auto* attr = reinterpret_cast<struct nlattr*>(reinterpret_cast<char*>(genl) + GENL_HDRLEN);

    while (rest >= sizeof(struct nlattr))
    {
        if (attr->nla_len < sizeof(struct nlattr) || attr->nla_len > rest)
        {
            vErrStr_ = "[Genl] Failed to resolve family ID: Malformed Netlink attribute length";
            return false;
        }

        if (attr->nla_type == CTRL_ATTR_FAMILY_ID)
        {
            if (attr->nla_len <
                    static_cast<__u16>(sizeof(struct nlattr) + sizeof(familyId_)))
            {
                vErrStr_ = "[Genl] Failed to resolve family ID: "
                           "Unexpected payload size for family ID attribute";

                return false;
            }

            std::memcpy(&familyId_,
                        reinterpret_cast<char*>(attr) + sizeof(struct nlattr),
                        sizeof(familyId_));

            return true;
        }

        size_t step = NLA_ALIGN(attr->nla_len);

        if (rest > step)
        {
            rest -= step;
            attr = reinterpret_cast<struct nlattr*>(reinterpret_cast<char*>(attr) + step);
            continue;
        }

        break;
    }

    vErrStr_ = "[Genl] Failed to resolve family ID: "
               "Family ID attribute is missing in kernel response";

    return false;
}
