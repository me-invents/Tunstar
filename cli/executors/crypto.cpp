/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file crypto.cpp
 * @brief Cryptographic operations
 */

#include "crypto.h"

#include <openssl/evp.h>
#include <openssl/pem.h>

bool Crypto::keygen(std::string& privKey, std::string& pubKey)
{
    // Create context
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);

    if (!ctx)
    {
        errStr_ = "[Crypto] Failed to generate X25519 keys pair: context creation failed";
        return false;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0)
    {
        EVP_PKEY_CTX_free(ctx);
        errStr_ = "[Crypto] Failed to generate X25519 keys pair: keygen initialization failed";
        return false;
    }

    // Create EVP_PKEY
    EVP_PKEY* pkey = nullptr;

    if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
    {
        EVP_PKEY_CTX_free(ctx);
        errStr_ = "[Crypto] Failed to generate X25519 keys pair: key generation failed";
        return false;
    }

    EVP_PKEY_CTX_free(ctx);

    // X25519: private and public keys are always 32 bytes
    unsigned char privKeyRaw[keyRawLen] = {0};
    size_t privateRawLen = keyRawLen;

    unsigned char pubKeyRaw[keyRawLen] = {0};
    size_t publicRawLen = keyRawLen;

    if (EVP_PKEY_get_raw_private_key(pkey, privKeyRaw, &privateRawLen) <= 0 ||
        EVP_PKEY_get_raw_public_key(pkey, pubKeyRaw, &publicRawLen) <= 0)
    {
        EVP_PKEY_free(pkey);
        errStr_ = "[Crypto] Failed to generate X25519 keys pair: context create error";
        return false;
    }

    EVP_PKEY_free(pkey);

    // Base64-encoded X25519: 44 characters plus a null terminator
    unsigned char privKeyB64[keyB64Len + 1] = {0};
    unsigned char pubKeyB64[keyB64Len + 1] = {0};

    if (EVP_EncodeBlock(privKeyB64, privKeyRaw, privateRawLen) != keyB64Len ||
        EVP_EncodeBlock(pubKeyB64, pubKeyRaw, publicRawLen) != keyB64Len)
    {
        errStr_ = "[Crypto] Failed to generate X25519 keys pair: Base64 encoding failed";
        return false;
    }

    // Save
    privKey.assign(reinterpret_cast<char*>(privKeyB64), keyB64Len);
    pubKey.assign(reinterpret_cast<char*>(pubKeyB64), keyB64Len);

    return true;
}

const std::string& Crypto::getLastErrStr() const
{
    return errStr_;
}

