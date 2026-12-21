/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file compat.h
 * @brief Compatibility helpers for building across Linux kernel versions
 */

#ifndef TUNSTAR_COMPAT_H
#define TUNSTAR_COMPAT_H

#include <linux/version.h>

#if !defined(__LITTLE_ENDIAN) || !defined(CONFIG_64BIT)
    #error "Tunstar currently supports 64-bit little-endian architectures only"
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    #error "Linux kernel 6.12.0 or newer is required"
#endif

/**
 * @brief Compatibility ChaCha state type and array-based helper wrappers
 *
 * Starting with Linux 6.16, the ChaCha library API replaced raw u32 arrays with
 * a typed struct chacha_state wrapper and added word-count macros to improve type
 * safety and state zeroization; older kernels pass the underlying u32 array directly
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 16, 0)
    #ifndef CHACHA_STATE_WORDS
        #define CHACHA_STATE_WORDS 16
    #endif

    #ifndef CHACHA_KEY_WORDS
        #define CHACHA_KEY_WORDS (CHACHA_KEY_SIZE / sizeof(u32))
    #endif

    struct chacha_state
    {
        u32 x[CHACHA_STATE_WORDS];
    };

    #define COMPAT_CHACHA_INIT(state, key, iv) \
        chacha_init((state)->x, (key), (u8 *)(iv))

    #define COMPAT_CHACHA20_CRYPT(state, dst, src, bytes) \
        chacha20_crypt((state)->x, (dst), (u8 *)(src), (bytes))

    static inline void compat_chacha_zeroize_state(struct chacha_state *state)
    {
        memzero_explicit(state, sizeof(*state));
    }

    #define COMPAT_CHACHA_ZEROIZE_STATE(state) \
        compat_chacha_zeroize_state((state))
#else
    #define COMPAT_CHACHA_INIT(state, key, iv) \
        chacha_init((state), (key), (iv))

    #define COMPAT_CHACHA20_CRYPT(state, dst, src, bytes) \
        chacha20_crypt((state), (dst), (src), (bytes))

    #define COMPAT_CHACHA_ZEROIZE_STATE(state) \
        chacha_zeroize_state((state))
#endif

/**
 * @brief Compatibility wrapper for RFC 4648 Base64 decoding via base64_decode()
 *
 * Newer kernels extended base64_decode() with padding control and enum base64_variant
 * (including BASE64_STD) so callers can select standard RFC 4648 decoding explicitly
 * instead of the legacy 3-argument API. Feature detection is performed in Makefile,
 * which defines HAVE_BASE64_VARIANT when supported by the target kernel headers.
 */
#ifndef HAVE_BASE64_VARIANT
    #define COMPAT_BASE64_DECODE_STD(src, len, dst) \
        base64_decode((src), (len), (dst))
#else
    #define COMPAT_BASE64_DECODE_STD(src, len, dst) \
        base64_decode((src), (len), (dst), true, BASE64_STD)
#endif

/**
 * @brief Compatibility wrapper for udp_tunnel_xmit_skb() trailing ipcb_flags argument
 *
 * Newer kernels added a 13th u16 ipcb_flags parameter to udp_tunnel_xmit_skb() so
 * callers can pass extra IPv4 control-block flags directly into the UDP tunnel
 * transmit path. Feature detection is performed in Makefile, which defines
 * HAVE_UDP_TUNNEL_XMIT_IPCB_FLAGS when supported by the target kernel headers.
 */
#ifdef HAVE_UDP_TUNNEL_XMIT_IPCB_FLAGS
    #define COMPAT_UDP_TUNNEL_XMIT_SKB(rt,         \
                                       sk,         \
                                       skb,        \
                                       src,        \
                                       dst,        \
                                       tos,        \
                                       ttl,        \
                                       df,         \
                                       src_port,   \
                                       dst_port,   \
                                       xnet,       \
                                       nocheck,    \
                                       ipcb_flags) \
                                                   \
                   udp_tunnel_xmit_skb((rt),       \
                                       (sk),       \
                                       (skb),      \
                                       (src),      \
                                       (dst),      \
                                       (tos),      \
                                       (ttl),      \
                                       (df),       \
                                       (src_port), \
                                       (dst_port), \
                                       (xnet),     \
                                       (nocheck),  \
                                       (ipcb_flags))
#else
    #define COMPAT_UDP_TUNNEL_XMIT_SKB(rt,         \
                                       sk,         \
                                       skb,        \
                                       src,        \
                                       dst,        \
                                       tos,        \
                                       ttl,        \
                                       df,         \
                                       src_port,   \
                                       dst_port,   \
                                       xnet,       \
                                       nocheck,    \
                                       ipcb_flags) \
                                                   \
                   udp_tunnel_xmit_skb((rt),       \
                                       (sk),       \
                                       (skb),      \
                                       (src),      \
                                       (dst),      \
                                       (tos),      \
                                       (ttl),      \
                                       (df),       \
                                       (src_port), \
                                       (dst_port), \
                                       (xnet),     \
                                       (nocheck))
#endif

/**
 * @brief Compatibility mapping for BLAKE2s context type and one-shot argument order
 *
 * Starting with Linux 6.19, struct blake2s_state was renamed to struct blake2s_ctx
 * and blake2s() switched to (key, keylen, in, inlen, out, outlen) order to match
 * the unified kernel library crypto conventions across hash and MAC helpers.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)
    #define COMPAT_BLAKE2S_CTX \
        struct blake2s_state

    #define COMPAT_BLAKE2S(key, keylen, in, inlen, out, outlen) \
        blake2s((out), (in), (key), (outlen), (inlen), (keylen))
#else
    #define COMPAT_BLAKE2S_CTX \
        struct blake2s_ctx

    #define COMPAT_BLAKE2S(key, keylen, in, inlen, out, outlen) \
        blake2s((key), (keylen), (in), (inlen), (out), (outlen))
#endif

/**
 * @brief Compatibility wrapper for kernel_bind() address pointer type
 *
 * Starting with Linux 6.19 (also briefly backported in 6.18.57..6.18.61 before
 * being reverted in 6.18.62), kernel_bind() expects struct sockaddr_unsized *
 * instead of struct sockaddr * to avoid fixed-size buffer assumptions on
 * variable-length socket addresses.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 57) || \
    (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 62) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0))

    #define COMPAT_KERNEL_BIND(sock, addr, len) \
        kernel_bind((sock), (struct sockaddr *)(addr), (len))
#else
    #define COMPAT_KERNEL_BIND(sock, addr, len) \
        kernel_bind((sock), (struct sockaddr_unsized *)(addr), (len))
#endif

/**
 * @brief Compatibility wrapper for setup_udp_tunnel_sock() socket argument
 *
 * Starting with Linux 7.1.5 (and distribution backports into 7.0 kernels),
 * setup_udp_tunnel_sock() takes struct sock * directly instead of struct socket *
 * to avoid unnecessary indirection through the socket wrapper layer. In addition
 * to the version check, Makefile inspects the kernel headers and defines
 * HAVE_SETUP_UDP_TUNNEL_SOCK_SK when backported to older kernel versions.
 */
#if defined(HAVE_SETUP_UDP_TUNNEL_SOCK_SK) || LINUX_VERSION_CODE >= KERNEL_VERSION(7, 1, 5)
    #define COMPAT_SETUP_UDP_TUNNEL_SOCK(net, sk, cfg) \
        setup_udp_tunnel_sock((net), (sk), (cfg))
#else
    #define COMPAT_SETUP_UDP_TUNNEL_SOCK(net, sk, cfg) \
        setup_udp_tunnel_sock((net), (sk)->sk_socket, (cfg))
#endif

#endif // TUNSTAR_COMPAT_H
