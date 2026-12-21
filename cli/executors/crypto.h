/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file crypto.h
 * @brief Cryptographic operations
 */

#pragma once

#include <string>

/**
 * @class Crypto
 * @brief Set of cryptographic operations
 */
class Crypto
{
public:
    /**
     * @brief Generate a X25519 key pair (Base64)
     * @param [out] privKey Private key
     * @param [out] pubKey Public key
     * @return true - if generation is successful
     */
    bool keygen(std::string& privKey, std::string& pubKey);

    /**
    * @brief Get the description of the last error
    * @return Error description string
    */
   const std::string& getLastErrStr() const;

public:
    static constexpr size_t keyRawLen = 32;
    static constexpr size_t keyB64Len = 44;

private:
    std::string errStr_;
};
