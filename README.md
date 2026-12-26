# Tunstar

**Tunstar** is an experimental VPN platform for Linux featuring its own stateless encrypted protocol over UDP.

The project consists of two main components: a Linux kernel module (where all networking and cryptography take place) and a management CLI utility. A graphical client is planned for the future.

By parallelizing encryption across both RX and TX paths, Tunstar confidently handles gigabit traffic and above. Replay and DoS attack protections are built directly into the protocol layer.

## Key Features

- **Linux kernel module**: creates a virtual L3 adapter (without L2 headers, ARP, or intermediate qdisc queues).
- **Custom protocol over UDP**: stateless architecture separating messages into handshake and data transport.
- **Modern cryptography and protection**: X25519 ECDH, ChaCha20, 16-byte BLAKE2s tag, TAI64N timestamps, and a sliding nonce window for replay protection.
- **Flexible peer management**: supports multiple peers with non-overlapping IPv4 subnets and dynamic endpoint updates when a peer's IP/port changes on the fly.
- **Various network topologies**: connect machines into a unified virtual local network (as if wired through a single router) or route all external traffic through your own VPS.
- **Routing and DNS**: automatic route and DNS configuration from the config file, or manual control.
- **Multi-adapter support**: run multiple independent virtual adapters simultaneously.
- **Performance**: multi-threaded packet processing via padata preserving packet order, with zero packet copying in memory (zero-copy approach).
- **Native management**: interacts with the kernel via RTNL and Generic Netlink from the CLI utility, with the ability to manage an adapter created via CLI purely through RTNL (`ip link`, etc.).

## Supported Platforms

- **OS**: Linux x86_64/ARM64 (64-bit little-endian systems), including Embedded Linux.
- **Kernel**: developed on kernel **7.0.0**, with backward compatibility ensured for kernels **6.12** and newer. Testing on kernels below or above this range has not been performed.

## Architecture

The CLI utility is responsible solely for parsing the config file and passing settings to the kernel. All traffic processing, inter-peer routing, and encryption run entirely in kernel space.

```text
       Configuration file
               │
               ▼
systemd ──> Management CLI ──> RTNL / Generic Netlink ──> Kernel module
                                                                │
               ┌────────────────────────────────────────────────┘
               │
               ├──> virtual L3 adapter
               ├──> inter-peer routing
               ├──> session management (handshake, ChaCha20)
               ├──> RX / TX packet processing (padata + NAPI)
               └──> UDP transport
```

### Key Architectural Decisions

- **Stateless approach and seamless sessions**: instead of heavy persistent connections, packets are exchanged over UDP with minimal state. An active session stays alive through data traffic itself or lightweight key rotation packets, while a three-slot model per peer (`current`, `previous`, `handshake`) under RCU allows updating keys without interrupting the stream or losing delayed packets. Keepalive is provided for clients behind NAT.
- **Declarative peer model**: the config describes the target state of the adapter. While the adapter is up, the peer list is fixed (currently capped at **1000 peers** per adapter). To add or remove a peer, update the config and restart the adapter.
  - *Outbound traffic*: the peer is selected in O(1) using a binary prefix tree based on the destination IPv4 address.
  - *Inbound traffic*: during handshake, the peer is identified by its X25519 public key (transmitted in encrypted form); during data transfer, it is looked up in O(1) via a 64-bit `session_id`.
- **Replay and DoS protection**: incoming data packets are checked against a 2048-packet sliding nonce window with two-stage filtering (dropping junk before cryptography and shifting the window strictly after verifying `auth_tag`). Handshake packets use TAI64N timestamp validation and a strict queue limit on concurrently processed requests.
- **Multithreading, lock-free, and backpressure**: encryption and decryption are parallelized across CPU cores via padata while preserving packet order. Session lookups and traffic forwarding operate without mutexes (using RCU, `seqcount`, and per-peer rings with NAPI), heavy handshakes are offloaded to a background worker, and delayed socket orphaning on outbound packets provides natural backpressure from the kernel.

## Security

Confidentiality, integrity, and mutual authentication are enforced at the protocol level (X25519, ChaCha20, BLAKE2s, TAI64N, sliding replay-protection window), and all temporary keys and session structures are explicitly zeroed out in kernel memory upon removal. 

To ensure runtime safety and concurrency correctness, the kernel module was verified under load with **KASAN** and **LOCKDEP** enabled.

Access policies, traffic filtering, and kill-switch are intentionally not built into the VPN - they are handled using standard Linux tools (`nftables`, `iptables`, `ip rule`).

## System Integration

The virtual adapter is registered via standard RTNL, so the system sees it as a regular network adapter. Standard `nftables` / `iptables` rules and policy routing apply to it without workarounds.

You can bring up, stop, and configure the adapter manually via the CLI or automate startup with systemd (including clean DNS restoration on shutdown). DKMS configuration is provided for automatic module rebuilds on kernel updates, along with scripts to package the project into a `.deb` package.

## Performance Benchmarks

By operating entirely in kernel space, parallelizing via padata, and following a zero-copy approach, Tunstar comfortably handles multi-gigabit traffic:
- **Synthetic testbed (QEMU/KVM, 4 vCPUs)**: **2.24 Gbps** on a single TCP stream and **2.15 Gbps** across 4 streams with default settings.
- **Real-world link to VPS (200 Mbps)**: **181 Mbps** over Tunstar vs. **188 Mbps** direct (~96% utilization of available bandwidth excluding encapsulation headers).

These numbers are not the ceiling: throughput can be increased if needed by tuning internal kernel module constants (queue sizes and the nonce window), though they are intentionally kept balanced by default to save memory.

Detailed measurements and testbed descriptions: [Performance Benchmarks](docs/benchmarks.md).

## Limitations

Since the project is experimental, it has several limitations. Some of them are intentional architectural choices for predictability and speed:
1. **Static peer model** - adding or removing peers and rotating their static keys on the fly is not supported; the config acts as a single snapshot of the adapter's state (while session keys are regularly rotated automatically).
2. **Peer subnets must not overlap** - Longest Prefix Match (LPM) is intentionally omitted for configuration simplicity and O(1) peer lookup.

Current temporary limitations include **IPv4-only** support and the lack of a CLI command to view per-peer statistics.

For full details on all architectural and current limitations, see: [Known Limitations](docs/limitations.md).

## Roadmap

The project is developed in spare time and is open to community suggestions. Main plans for upcoming releases:
- **IPv6 support** (inside the tunnel and for the outer UDP transport);
- **Per-peer statistics and monitoring** in the CLI (`tunstar --show`);
- **Handshake protection under flood** (Stateless Cookie Reply) and **traffic obfuscation**;
- **Graphical client** and **Android support**.

Detailed development plan and feature discussion: [Roadmap](docs/roadmap.md).

## Build and Installation

The project can be built either as a ready-to-install `.deb` package with DKMS support or separately from source (kernel module + C++ CLI utility).

- [Build and Installation Guide](docs/build-and-install.md)

## Configuration

A single configuration file describes one virtual adapter and its list of peers; both automatic mode (configuring addresses, routes, and DNS) and manual mode (`create_only`) are supported.

- [Configuration and Usage Guide](docs/configuration-and-usage.md)

## Architecture Notes

For those interested in digging into the protocol implementation details and kernel module internals:
- [Repository Structure](docs/repo-structure.md)
- [RX Pipeline: Receiving and Processing Inbound Traffic](docs/rx-pipeline.md)
- [TX Pipeline: Sending and Encrypting Outbound Traffic](docs/tx-pipeline.md)
- [Handshake and Cryptography](docs/handshake-and-crypto.md)
- [Session Lifecycle and Rotation](docs/sessions.md)
- [Replay and DoS Attack Protection](docs/replay-and-dos.md)

## Why Another VPN?

Tunstar was created as a compact and transparent playground to design and test a custom VPN protocol in the Linux kernel from scratch without extra layers of abstraction. The project is largely inspired by the elegance and minimalism of **WireGuard** - huge respect to its author for setting the industry benchmark. At the same time, the protocol itself, all implementation details, and the Tunstar codebase are completely original.

In the future (as spare time allows), there are plans to add a graphical client, Android support, and traffic obfuscation - there are already a couple of interesting ideas on that front.

## Contributing

The source code is open. If you find a bug, have an idea for improvement, or have a question about the architecture, please open an **Issue**.

Please open a **Pull Request** with new features or major changes only after prior discussion and agreement in an **Issue**.

When preparing a **Pull Request**, please adhere to the code style used in the repository:
- **Consistent formatting**: the kernel module code is intentionally written not according to Linux Kernel coding style guidelines, but follows the style of the user-space part (except using `snake_case` instead of `camelCase` for variables) so that the entire codebase looks uniform.
- **Detailed comments**: slightly "verbose" comments are welcome here - they do not get in the way of self-documenting code and help others grasp the logic faster.

## Author and Contacts

- **Author**: `me-invents`
- **Email**: `me.invents@gmail.com`

## License

This project is distributed under the **GPLv2** license.

