/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file i_netlink.h
 * @brief Base functionality for Netlink communication
 */

#pragma once

#include <cstring>
#include <string>

#include <linux/netlink.h>

class INetlink
{
public:
    /**
     * @brief Constructtor
     */
    INetlink();

    /**
     * @brief Destructor
     */
    virtual ~INetlink();

    // Assignment and transfer are prohibited
    INetlink(const INetlink&) = delete;
    INetlink& operator=(const INetlink&) = delete;
    INetlink(INetlink&&) = delete;
    INetlink& operator=(INetlink&&) = delete;

    /**
     * @brief Open and initialize Netlink communication
     * @return true - if initialization completed successfully
     */
    virtual bool open() = 0;

    /**
    * @brief Get the description of the last error
    * @return Error description string
    */
   const std::string& getLastErrStr() const;

protected:
    /**
     * @brief Create and bind a Netlink socket
     * @param [in] protocol Netlink protocol identifier
     * @return true - if the socket was successfully created and bound
     */
    bool createSocket(int protocol);

    /**
     * @brief Close the currently opened Netlink socket
     */
    void closeSocket();

    /**
     * @brief Send a Netlink message
     * @param [in] buf Message buffer
     * @param [in] len Message length in bytes
     * @return true - if the message was sent successfully
     */
    bool sendMsg(const void* buf, size_t len);

    /**
     * @brief Receive a Netlink message
     * @param [out] buf Buffer for received data
     * @param [in] maxLen Length of the receive buffer in bytes
     * @param [out] recvLen Actual number of received bytes (optional)
     * @return true - if a valid message was received
     */
    bool recvMsg(void* buf, size_t maxLen, size_t* recvLen = nullptr);

    /**
     * @brief Check whether a Netlink response contains an error
     * @param [in] buf Buffer of received data
     * @return true - if the response contains an error
     */
    bool isErrResponse(const void* buf);

    /**
     * @brief Append a Netlink attribute to a message buffer
     * @param [in,out] buf Netlink message buffer
     * @param [in,out] offset Current write offset, updated after insertion
     * @param [in] type Netlink attribute type
     * @param [in] data Attribute payload
     * @param [in] len Payload size in bytes
     */
    void putAttr(char* buf, size_t& offset, __u16 type, const void* data, __u16 len) const;

protected:
    int socket_;

    std::string errStr_;
    std::string vErrStr_;
};
