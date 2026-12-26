# TX Pipeline

The **TX Pipeline** is responsible for receiving outbound IPv4 packets from the Linux networking stack, encrypting them, encapsulating them into the Tunstar protocol, and transmitting them over UDP.

Just like on the receive path, its core principle is to parallelize heavy cryptography across all available CPU cores via padata, while preserving strict packet transmission ordering per peer.

## Main Pipeline Tasks

- Receiving outbound packets from the Linux networking stack via the virtual L3 adapter.
- Looking up the peer in O(1) time by destination IPv4 address.
- Acquiring the active session without locks (or queuing the packet while waiting for a handshake).
- Allocating a monotonic `nonce8` sequence number and preparing the protocol header.
- Parallel encryption and authentication tag computation in padata.
- Ordered socket orphaning, route lookup, and transmission via the kernel UDP transport.

## Processing Overview

```text
                               Linux networking stack
                                        │
                                        v
                               Virtual L3 adapter
                                        │
                                        v
                        Peer lookup by destination IP (O(1))
                                        │
                                        v
                              Active session lookup
                     ┌──────────────────┴──────────────────┐
                     │ No active session                   │ Active session
                     v                                     │
         Peer pending queue                                │
     + trigger background handshake                        │
                     │                                     │
                     └─────────> (after handshake) ────────┤
                                                           │
                                                           v
                                            padata parallel stage
                                         (various cores: nonce8, encryption)
                                                           │
                                                           v
                                           padata sequential stage
                                            (CPU core pinned to peer:
                                          socket orphan, route lookup, UDP)
                                                           │
                                                           v
                                                 Physical interface
```

## Outbound Transport Packet Format

When the virtual adapter is created, headroom is pre-reserved at the beginning of the buffer (`needed_headroom`) for the Tunstar protocol header, UDP header, and outer IPv4 header. This allows prepending all headers without memory reallocation:

```text
Outer IP (20 bytes)
UDP (8 bytes)
Protocol Header (36 bytes)
  ├── pkt_type (4 bytes, LE)
  ├── session_id (8 bytes, LE)
  ├── nonce8 (8 bytes, LE)
  └── auth_tag (16 bytes)
Encrypted payload (0 bytes for keepalive, otherwise encrypted IPv4 packet)
```

## Packet Reception and Peer Selection

To the Linux networking stack, the `tunstar` adapter operates as a pure L3 interface with no link-layer headers (`hard_header_len = 0`) and no shared intermediate queue (`IFF_NO_QUEUE`, `lltx = true`).

1. **IP protocol**: currently, only IPv4 is supported (locally generated, forwarded, or VPN-routed traffic). Packets of other protocols are immediately dropped and increment the `tx_dropped` counter. IPv6 support is planned for the future.
2. **Peer lookup in O(1)**: the target peer is resolved instantaneously by destination IPv4 address via a binary prefix tree.

## Session Selection and Pre-Handshake Buffering

Once the peer is selected, its current active session is retrieved under RCU with an atomic reference count increment. The session provides access to the encryption and authentication keys, the remote `session_id`, and the outbound packet counter.

- **If no active session exists yet**, the packet is not dropped immediately. Instead, it is placed into the peer's dedicated ring buffer while a handshake is triggered in the background. Once the session is established, queued packets are drained from the ring and submitted to the padata pipeline.
- **If the pending ring overflows** (during a sudden traffic burst before the handshake completes), the oldest packet is evicted and freed, incrementing `tx_dropped`. In practice, this does not cause issues: transport protocols inside the tunnel (such as TCP) handle such drops normally.

## Packet Processing in the Pipeline (padata)

When a session is already active, packets bypass waiting queues and go straight into the padata pipeline, which is divided into two stages.

### Parallel Stage (padata)

Jobs are distributed across available CPU cores via round-robin without global locks. This stage performs:
1. Allocating an atomic non-zero `nonce8` counter and constructing the 36-byte protocol header.
2. Encrypting the inner IPv4 packet in-place within the existing `sk_buff` buffer.
3. Computing the 16-byte `auth_tag` over the first 20 bytes of the header and the encrypted payload (for keepalive packets, only the 20-byte header prefix is authenticated).
4. Prepending the 36-byte header ahead of the payload inside the pre-reserved headroom.

### Sequential Stage and Transport Transmission

Because packets are encrypted on different CPU cores at varying speeds, padata reassembles them on the sequential stage (bound to a specific CPU per peer) strictly in their original order.

The final steps before the packet hits the network are performed here:
1. **Metadata cleanup and socket orphaning**: stale routing metadata and conntrack entries are cleared, and the packet is orphaned from its originating client socket (while preserving `fwmark`).
2. **Route lookup and transmission**: the route to the peer's current external endpoint is resolved (via a per-CPU route cache), transmitted byte/packet statistics are updated, and the packet is sent through the kernel UDP socket (configured with `fwmark` and a 16 MiB send buffer).

## Natural Backpressure and Congestion Control

The TX Pipeline implements a clean rate-control scheme without artificial throttling mechanisms:

- **Delayed socket orphaning**: while a packet waits for a handshake to complete and traverses the padata stages, it remains attached to the originating application's socket. Orphaning happens at the very last moment - right before UDP transmission.
- **Automatic sender throttling**: as a result, all packets in flight inside the Tunstar pipeline count toward the send buffer limit of the originating Linux socket. If the VPN cannot encrypt the stream fast enough, the socket quota fills up and the kernel naturally throttles the sending application.
- **Behavior under link congestion**: if encryption throughput exceeds network bandwidth, standard Linux mechanisms take over rate regulation - the physical interface's qdisc, the NIC driver, and TCP congestion control.

## Multithreading and Memory Management

Like the RX pipeline, the TX Pipeline is built around zero-copy principles and lock-free execution:

- **Zero-copy encapsulation**: encryption occurs directly in the original `sk_buff` buffer, and all outer headers (Tunstar, UDP, IPv4) are placed into pre-allocated headroom without copying payload data.
- **Lock-free hot path**: peer selection, session acquisition, and route caching operate via RCU, `seqcount`, and per-CPU structures without mutexes.
- **Fast allocations and packet accounting**: padata job contexts are allocated from a slab cache aligned to CPU cache lines, while a per-CPU in-flight packet counter ensures safe resource cleanup when stopping the adapter.

