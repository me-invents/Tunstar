/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file rtnl.cpp
 * @brief RTNETLINK client for adapter, address, route and rule management.
 */

#include "rtnl.h"

#include <arpa/inet.h>
#include <net/if.h>

#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>

#include <cstring>
#include <unordered_set>

namespace
{
    constexpr char kind[] = "tunstar";
    constexpr uint32_t firstTableId = 70000;
    constexpr uint32_t lastTableId = 79999;
}

bool Rtnl::open()
{
    if (!createSocket(NETLINK_ROUTE))
    {
        errStr_ = "[Rtnl] Failed to open Netlink channel: " + vErrStr_;
        return false;
    }

    return true;
}

const std::string Rtnl::tunstarKind() const
{
    return std::string(kind);
}

bool Rtnl::createAdapter(const std::string& ifName)
{
    char buf[512] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = RTM_NEWLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

    auto* ifm = reinterpret_cast<struct ifinfomsg*>(NLMSG_DATA(nlh));
    ifm->ifi_family = AF_UNSPEC;

    size_t offset = NLMSG_LENGTH(sizeof(struct ifinfomsg));

    // IFLA_IFNAME
    putAttr(buf, offset, IFLA_IFNAME, ifName.c_str(), static_cast<__u16>(ifName.length() + 1));

    // Open the IFLA_LINKINFO container (nested attribute)
    auto* nestedAttr = reinterpret_cast<struct nlattr*>(buf + offset);
    nestedAttr->nla_type = IFLA_LINKINFO;

    // -- advance the offset by the header size only, without alignment
    //    (the nested IFLA_INFO_KIND attribute follows immediately)
    offset += sizeof(nlattr);

    // -- IFLA_INFO_KIND
    putAttr(buf, offset, IFLA_INFO_KIND, kind, sizeof(kind));

    // Close the IFLA_LINKINFO container (the length must not include alignment padding)
    nestedAttr->nla_len = sizeof(struct nlattr) + (sizeof(struct nlattr) + sizeof(kind));

    nlh->nlmsg_len = static_cast<__u32>(offset);

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Rtnl] Failed to create adapter: " + vErrStr_;
        return false;
    }

    return true;
}

bool Rtnl::deleteAdapter(int ifindex)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = RTM_DELLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    auto* ifm = reinterpret_cast<struct ifinfomsg*>(NLMSG_DATA(nlh));
    ifm->ifi_family = AF_UNSPEC;
    ifm->ifi_index = ifindex;

    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Rtnl] Failed to delete adapter: " + vErrStr_;
        return false;
    }

    return true;
}

bool Rtnl::setupLink(int ifindex, bool up)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = RTM_NEWLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    auto* ifm = reinterpret_cast<struct ifinfomsg*>(NLMSG_DATA(nlh));

    ifm->ifi_family = AF_UNSPEC;
    ifm->ifi_index = ifindex;
    ifm->ifi_flags = up ? IFF_UP : 0;
    ifm->ifi_change = IFF_UP;

    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        if (up)
            errStr_ = "[Rtnl] Failed to bring adapter up: " + vErrStr_;
        else
            errStr_ = "[Rtnl] Failed to bring adapter down: " + vErrStr_;

        return false;
    }

    return true;
}

bool Rtnl::setAddress(int ifindex, uint32_t addressBe, uint8_t prefixLen)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = RTM_NEWADDR;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;

    auto* ifa = reinterpret_cast<ifaddrmsg*>(NLMSG_DATA(nlh));
    ifa->ifa_family = AF_INET;
    ifa->ifa_prefixlen = prefixLen;
    ifa->ifa_scope = RT_SCOPE_UNIVERSE;
    ifa->ifa_index = ifindex;

    size_t offset = NLMSG_LENGTH(sizeof(ifaddrmsg));

    // Adapter local address
    putAttr(buf, offset, IFA_LOCAL, &addressBe, sizeof(addressBe));

    // Adapter address (same as local address because the adapter is not point-to-point)
    putAttr(buf, offset, IFA_ADDRESS, &addressBe, sizeof(addressBe));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Rtnl] Failed to assign address to adapter: " + vErrStr_;
        return false;
    }

    return true;
}

bool Rtnl::setMtu(int ifindex, uint32_t mtu)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf);
    nlh->nlmsg_type = RTM_NEWLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    auto* ifm = reinterpret_cast<struct ifinfomsg*>(NLMSG_DATA(nlh));
    ifm->ifi_family = AF_UNSPEC;
    ifm->ifi_index = ifindex;

    size_t offset = NLMSG_LENGTH(sizeof(struct ifinfomsg));

    putAttr(buf, offset, IFLA_MTU, &mtu, sizeof(mtu));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Rtnl] Failed to set adapter MTU: " + vErrStr_;
        return false;
    }

    return true;
}

bool Rtnl::addRoute(int ifindex, uint32_t networkBe, uint8_t prefixLen)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<nlmsghdr*>(buf);
    nlh->nlmsg_type = RTM_NEWROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

    auto* rtm = reinterpret_cast<rtmsg*>(NLMSG_DATA(nlh));
    rtm->rtm_family = AF_INET;
    rtm->rtm_table = RT_TABLE_MAIN;
    rtm->rtm_protocol = RTPROT_BOOT;
    rtm->rtm_scope = RT_SCOPE_LINK;
    rtm->rtm_type = RTN_UNICAST;
    rtm->rtm_dst_len = prefixLen;

    size_t offset = NLMSG_LENGTH(sizeof(rtmsg));

    putAttr(buf, offset, RTA_DST, &networkBe, sizeof(networkBe));
    putAttr(buf, offset, RTA_OIF, &ifindex, sizeof(ifindex));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Rtnl] Failed to add route to main routing table: " + vErrStr_;
        return false;
    }

    return true;
}

bool Rtnl::addDefaultRoute(int ifindex, uint32_t tableId)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<nlmsghdr*>(buf);
    nlh->nlmsg_type = RTM_NEWROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

    auto* rtm = reinterpret_cast<rtmsg*>(NLMSG_DATA(nlh));
    rtm->rtm_family = AF_INET;
    rtm->rtm_table = RT_TABLE_UNSPEC;
    rtm->rtm_protocol = RTPROT_BOOT;
    rtm->rtm_scope = RT_SCOPE_UNIVERSE;
    rtm->rtm_type = RTN_UNICAST;

    rtm->rtm_dst_len = 0;

    size_t offset = NLMSG_LENGTH(sizeof(rtmsg));

    putAttr(buf, offset, RTA_TABLE, &tableId, sizeof(tableId));
    putAttr(buf, offset, RTA_OIF, &ifindex, sizeof(ifindex));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        errStr_ = "[Rtnl] Failed to add default route: " + vErrStr_;
        return false;
    }

    return true;
}

bool Rtnl::setupFwmarkRule(uint32_t fwmark, uint32_t tableId, bool add)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<nlmsghdr*>(buf);

    if (add)
    {
        nlh->nlmsg_type = RTM_NEWRULE;
        nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    }
    else
    {
        nlh->nlmsg_type = RTM_DELRULE;
        nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    }

    auto* frh = reinterpret_cast<fib_rule_hdr*>(NLMSG_DATA(nlh));
    frh->action = FR_ACT_TO_TBL;
    frh->family = AF_INET;
    frh->table = tableId;
    frh->flags = FIB_RULE_INVERT;

    size_t offset = NLMSG_LENGTH(sizeof(fib_rule_hdr));

    putAttr(buf, offset, FRA_FWMARK, &fwmark, sizeof(fwmark));
    putAttr(buf, offset, FRA_TABLE, &tableId, sizeof(tableId));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        if (add)
            errStr_ = "[Rtnl] Failed to add fwmark policy routing rule: " + vErrStr_;
        else
            errStr_ = "[Rtnl] Failed to remove fwmark policy routing rule: " + vErrStr_;

        return false;
    }

    return true;
}

bool Rtnl::setupSuppressMainRule(bool add)
{
    char buf[256] = {0};

    auto* nlh = reinterpret_cast<nlmsghdr*>(buf);

    if (add)
    {
        nlh->nlmsg_type = RTM_NEWRULE;
        nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    }
    else
    {
        nlh->nlmsg_type = RTM_DELRULE;
        nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    }

    auto* frh = reinterpret_cast<fib_rule_hdr*>(NLMSG_DATA(nlh));
    frh->family = AF_INET;
    frh->action = FR_ACT_TO_TBL;
    frh->table = RT_TABLE_MAIN;

    size_t offset = NLMSG_LENGTH(sizeof(fib_rule_hdr));

    uint32_t suppressPrefixLen = 0;

    putAttr(buf, offset, FRA_SUPPRESS_PREFIXLEN, &suppressPrefixLen, sizeof(suppressPrefixLen));

    nlh->nlmsg_len = offset;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf)) || isErrResponse(buf))
    {
        if (add)
        {
            errStr_ = "[Rtnl] Failed to add suppress_prefixlength 0 rule for main routing table: "
                      + vErrStr_;
        }
        else
        {
            errStr_ = "[Rtnl] Failed to remove suppress_prefixlength 0 rule for main routing table: "
                      + vErrStr_;
        }

        return false;
    }

    return true;
}

bool Rtnl::getIfIndex(const std::string& ifName, int& ifIndex)
{
    ifIndex = if_nametoindex(ifName.c_str());

    if (ifIndex == 0)
    {
        errStr_ = "[Rtnl] The specified adapter does not exist";
        return false;
    }

    return true;
}

bool Rtnl::getAdapterKind(int ifindex, std::string& kind)
{
    char buf[4096] = {0};

    auto* nlh = reinterpret_cast<nlmsghdr*>(buf);
    nlh->nlmsg_type = RTM_GETLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST;

    auto* ifm = reinterpret_cast<ifinfomsg*>(NLMSG_DATA(nlh));
    ifm->ifi_family = AF_UNSPEC;
    ifm->ifi_index = ifindex;

    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg));

    size_t bytesRecv = 0;

    if (!sendMsg(buf, nlh->nlmsg_len) || !recvMsg(buf, sizeof(buf), &bytesRecv) || isErrResponse(buf))
    {
        errStr_ = "[Rtnl] Failed to get adapter kind attribute: " + vErrStr_;
        return false;
    }

    if (bytesRecv < NLMSG_LENGTH(sizeof(ifinfomsg)))
    {
        errStr_ = "[Rtnl] Failed to get adapter kind attribute: "
                  "Malformed or truncated Netlink response";

        return false;
    }

    nlh = reinterpret_cast<nlmsghdr*>(buf);

    if (nlh->nlmsg_type != RTM_NEWLINK)
    {
        errStr_ = "[Rtnl] Failed to get adapter kind attribute: Unexpected Netlink response";
        return false;
    }

    ifm = reinterpret_cast<ifinfomsg*>(NLMSG_DATA(nlh));

    int attrLen = IFLA_PAYLOAD(nlh);
    auto* attr = IFLA_RTA(ifm);

    while (RTA_OK(attr, attrLen))
    {
        if (attr->rta_type == IFLA_LINKINFO)
        {
            int nestedAttrLen = RTA_PAYLOAD(attr);
            auto* nestedAttr = reinterpret_cast<rtattr*>(RTA_DATA(attr));

            while (RTA_OK(nestedAttr, nestedAttrLen))
            {
                if (nestedAttr->rta_type == IFLA_INFO_KIND)
                {
                    kind = reinterpret_cast<const char*>(RTA_DATA(nestedAttr));
                    return true;
                }

                nestedAttr = RTA_NEXT(nestedAttr, nestedAttrLen);
            }
        }

        attr = RTA_NEXT(attr, attrLen);
    }

    errStr_ = "[Rtnl] Failed to get adapter kind attribute: "
              "Adapter kind attribute is missing in kernel response";

    return false;
}

bool Rtnl::findFreeTableId(uint32_t& tableId)
{
    char buf[65536] = {0};

    auto* nlh = reinterpret_cast<nlmsghdr*>(buf);
    nlh->nlmsg_type  = RTM_GETROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;

    auto* rtm = reinterpret_cast<rtmsg*>(NLMSG_DATA(nlh));

    // Although only IPv4 is used, route table IDs must be checked for all families
    rtm->rtm_family = AF_UNSPEC;

    rtm->rtm_table  = RT_TABLE_UNSPEC;
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));

    if (!sendMsg(buf, nlh->nlmsg_len))
    {
        errStr_ = "[Rtnl] Failed to find free routing table ID: " + vErrStr_;
        return false;
    }

    std::unordered_set<uint32_t> usedTableIds;

    bool dumpFinished = false;

    // Receive the dump response. It may arrive in multiple messages
    // (if all routes do not fit into a single Netlink message)
    while (true)
    {
        size_t bytesRecv = 0;

        if (!recvMsg(buf, sizeof(buf), &bytesRecv) || isErrResponse(buf))
        {
            errStr_ = "[Rtnl] Failed to find free routing table ID: " + vErrStr_;
            return false;
        }

        size_t rest = bytesRecv;

        auto* nlh = reinterpret_cast<nlmsghdr*>(buf);

        while (rest >= sizeof(nlmsghdr))
        {
            if (nlh->nlmsg_len < sizeof(nlmsghdr) || nlh->nlmsg_len > rest)
            {
                errStr_ = "[Rtnl] Failed to find free routing table ID: "
                          "Malformed or truncated Netlink message header";

                return false;
            }

            if (nlh->nlmsg_type == NLMSG_DONE)
            {
                dumpFinished = true;
                break;
            }

            if (nlh->nlmsg_type == NLMSG_ERROR)
            {
                errStr_ = "[Rtnl] Failed to find free routing table ID: Netlink dump error";
                return false;
            }

            if (nlh->nlmsg_type == RTM_NEWROUTE)
            {
                if (nlh->nlmsg_len < sizeof(nlmsghdr) + sizeof(rtmsg))
                {
                    errStr_ = "[Rtnl] Failed to find free routing table ID: "
                              "Malformed or truncated route message header";

                    return false;
                }

                auto* rth = reinterpret_cast<rtmsg*>(NLMSG_DATA(nlh));

                // If the table ID is greater than 255, look for it in the route attributes
                if (rth->rtm_table == RT_TABLE_UNSPEC || rth->rtm_table == RT_TABLE_COMPAT)
                {
                    int attrLen = RTM_PAYLOAD(nlh);
                    auto* attr = RTM_RTA(rth);

                    while (RTA_OK(attr, attrLen))
                    {
                        if (attr->rta_type == RTA_TABLE)
                        {
                            if (RTA_PAYLOAD(attr) < sizeof(uint32_t))
                            {
                                errStr_ = "Failed to find free routing table ID: "
                                          "Unexpected payload size for routing table attribute";

                                return false;
                            }

                            uint32_t rtTable = 0;
                            std::memcpy(&rtTable, RTA_DATA(attr), sizeof(rtTable));
                            usedTableIds.insert(rtTable);

                            break;
                        }

                        attr = RTA_NEXT(attr, attrLen);
                    }
                }
                // Store traditional table IDs (<= 255)
                else
                {
                    usedTableIds.insert(rth->rtm_table);
                }
            }

            size_t step = NLMSG_ALIGN(nlh->nlmsg_len);

            if (rest > step)
            {
                rest -= step;
                nlh = reinterpret_cast<nlmsghdr*>(reinterpret_cast<char*>(nlh) + step);
                continue;
            }

            break;
        }

        if (dumpFinished)
            break;
    }

    tableId = 0;

    for (auto i = firstTableId; i <= lastTableId; ++i)
    {
        if (!usedTableIds.contains(i))
        {
            tableId = i;
            break;
        }
    }

    if (tableId == 0)
    {
        errStr_ = "[Rtnl] Failed to find free routing table ID: "
                  "No available table IDs in the configured range";

        return false;
    }

    return true;
}
