# Known Limitations

The project is experimental and therefore has several limitations. Some of them are intentional architectural choices for simplicity, predictability, and performance, while others stem from the current stage of development and will be addressed as the project evolves.

## Intentional Architectural Limitations

### 1. Static Peer Model

The peer list is fixed when the adapter is created from the configuration file. Adding or removing peers, as well as changing their **static X25519 keys** on the fly (hot reload), is not supported (while symmetric session keys are regularly rotated automatically on every rekey) - modifying the participant list or permanent keys requires updating the config and restarting the adapter.

- **Why this is useful:** the configuration file always serves as the single source of truth, preventing desynchronization between settings on disk and state in the kernel. In the kernel, the peer table remains immutable throughout the adapter's lifetime (only dynamic state is synchronized: sessions, active endpoint, and the nonce window). Additionally, when providing commercial or corporate access, you can pre-allocate a pool of peers with headroom in the config (up to **1000 peers** per adapter) and enable or disable individual users instantaneously at the `nftables` / `ipset` level without restarting the adapter or interrupting sessions of other participants.

### 2. Non-Overlapping Peer Subnets (No LPM)

Each IPv4 subnet in the configuration must belong strictly to a single peer; overlapping prefixes (such as `10.0.0.0/8` and `10.10.0.0/16`) are rejected during configuration validation. Additionally, `/31` prefixes, non-zero host bits in the network address, and a non-zero address with a `/0` mask are disallowed (only the `0.0.0.0/0` default route is permitted). Longest Prefix Match (LPM) is not used.

- **Why this is useful:** configurations remain straightforward to read, subtle routing conflicts caused by overlapping masks are eliminated (especially for less experienced administrators), and target peer selection in the kernel executes in constant O(1) time.

### 3. Allowed Adapter MTU: 576–1380 Bytes

MTU is capped at **1380 bytes** (if larger packets are transmitted, they are handled normally with IP-level fragmentation).

- **Why this is useful:** the 1380-byte upper limit ensures that an encrypted UDP packet with Tunstar headers fits into a standard frame even on networks with extra encapsulation overhead (such as PPPoE, VLAN, or mobile networks) without fragmentation or loss of connection stability.

### 4. No Built-in kill-switch or Traffic Filtering

Access policies, peer-to-peer isolation, and blocking traffic when the tunnel drops (kill-switch) are not built into the kernel module or management utility.

- **Why this is useful:** Tunstar does not duplicate functionality already provided by the Linux networking stack - all filtering, NAT, and kill-switch tasks are handled using standard, proven OS tools (`nftables`, `iptables`, `ip rule`).

## Current Functional Limitations (Planned for Future Releases)

### 1. IPv4-Only Support

In the current version, only **IPv4** traffic is carried inside the tunnel (IPv6 packets are not processed by the adapter). When routing all traffic through the tunnel (`0.0.0.0/0`) on machines with active IPv6, it is recommended to temporarily disable IPv6 or block global IPv6 routes (`unreachable`) while the adapter is active to prevent queries from leaking outside the VPN. IPv6 support is planned for upcoming releases.

### 2. CLI Utility Limitations (Status Monitoring)

At the current stage, the CLI utility lacks a command to display per-peer statistics and active adapter status (similar to `wg show`). Upcoming releases plan to add output showing the list of peers, their current endpoint, last handshake timestamp, and received/transmitted traffic counters. Overall adapter statistics (transmitted and received bytes, packets, and dropped packets) can already be viewed using standard OS tools:

```bash
ip -s link show tunstar0
```

or

```bash
cat /proc/net/dev
```

### 3. Handshake Protection Under Distributed Flood

In the current version, DoS protection during the handshake relies on a hard limit on the incoming handshake queue, and the X25519 shared secret is computed before verifying the authentication tag (since the initiator's public key is transmitted encrypted). A stateless cookie address-verification mechanism (similar to Cookie Reply under high load) is not yet implemented: during a massive flood of well-formed requests, legitimate peers may have a harder time getting into the queue.

### 4. Target Platforms and Architectures

The project targets modern 64-bit **little-endian** Linux kernels (x86_64, ARM64). Other operating systems (Windows, macOS, BSD) and **big-endian** architectures are not supported. Development focuses primarily on **Linux**, **Embedded Linux**, and **Android**; porting to other platforms may be considered only if there is substantial (non-isolated) demand from the community.

