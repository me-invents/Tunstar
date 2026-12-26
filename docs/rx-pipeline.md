# RX Pipeline

The **RX Pipeline** is responsible for receiving, decrypting, and validating all inbound VPN traffic before passing it to the Linux networking stack.

Just like on the transmit path, its core principle is to offload heavy cryptography into parallel processing across all available CPU cores via padata, while preserving strict packet ordering per peer on the sequential stage.

## Main Pipeline Tasks

- Receiving inbound UDP packets directly in kernel space.
- Identifying the message type (handshake or transport packet).
- Fast lock-free lookup of the active session by 64-bit `session_id`.
- Preliminary and final replay-attack filtering.
- Parallel decryption and packet authentication in padata.
- Validating the inner IPv4 header and performing reverse-path filtering in O(1) (verifying that the source IP actually belongs to this peer).
- Delivering the decapsulated IP packet to the Linux networking stack via NAPI.

## Processing Overview

```text
                                UDP packet
                                    │
                                    v
                         Receive in softirq (kernel)
                                    │
                                    v
                         Identify packet type
                     ┌──────────────┴──────────────┐
                     │ Handshake                   │ Transport packet
                     │                             │ (Payload / Keepalive)
                     v                             v
         Inbound handshake queue       Session lookup + nonce prefilter
          (shared per adapter)                     │
                     │                             v
                     v                  padata parallel stage
       Asynchronous handshake           (various cores: decryption, IP)
              handler                              │
                                                   v
                                        padata sequential stage
                                         (CPU core pinned to peer)
                                       ┌───────────┴───────────┐
                                       │ Keepalive (0 bytes)   │ Payload
                                       v                       v
                             Update session state      Inbound packet ring
                                                           (per peer)
                                                               │
                                                               v
                                                           NAPI poll
                                                               │
                                                               v
                                                    Linux networking stack
```

## Inbound Transport Packet Format

In Tunstar, the authentication tag is placed inside the 36-byte protocol header rather than at the end of the packet:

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

## Packet Type Identification

Receiving and sending UDP traffic operates through a socket opened directly in kernel space. As soon as a UDP packet arrives, the `pkt_type` field at the start of its payload is inspected:

- **Handshake packets** and **transport packets** take separate processing branches.
- Within transport packets, the subtype (**payload** or **keepalive**) is determined after decryption by the remaining data length: if 0 bytes remain, it is a keepalive.

## Handshake Packet Processing

Asymmetric cryptography (X25519 ECDH) is an expensive operation, so it cannot be executed in softirq context.

- Upon receiving a handshake packet, the kernel places it into a shared adapter ring buffer and schedules a background worker.
- Per run, the worker processes a bounded number of packets (within a configured budget) and reschedules itself if necessary so as not to monopolize the CPU.
- The worker verifies the exact message length, decrypts and authenticates the fields, checks the TAI64N timestamp, updates the peer's current endpoint, and manages session creation or rotation.

## Transport Packet Processing

Transport traffic flows through a padata-based pipeline split into two stages: parallel and sequential.

### Lock-Free Session Lookup

Each transport packet carries a 64-bit `session_id` composed of two parts: `[48-bit generation | 16-bit slot index]`.

- Using the slot index under RCU, a pointer to the target session is read from the session table in constant O(1) time.
- The full 64-bit identifier is compared (protecting against collisions if a new session has already occupied the slot).
- The session's reference counter is atomically incremented so its structure cannot be freed while the packet is being processed on another core.

All of this identifies the peer and decryption keys without a single mutex or table scan even before queuing the packet into padata.

### Parallel Stage (padata)

After session lookup and a fast preliminary `nonce8` check, the packet is submitted to the padata parallel stage. The worker CPU core is selected via round-robin without global locks.

This stage performs the heaviest operations:
1. Saves the sender's external IP address and port (to update the peer's endpoint later if it has changed networks).
2. Linearizes the packet buffer if needed and strips the 36-byte protocol header.
3. Decrypts the data in-place and verifies the 16-byte `auth_tag` over the first 20 bytes of the header and the encrypted payload.
4. Classifies the packet as keepalive (0 bytes) or payload based on the remaining length.
5. For payload packets, validates the inner IPv4 header: minimum length, protocol version (IPv4), packet length validity (`tot_len`, trimming any trailing padding), and **reverse-path source address check** - verifying in O(1) via the prefix tree that the source IP actually belongs to this peer's subnet.

### Sequential Stage and Delivery to the Networking Stack

Because different packets belonging to the same peer are decrypted across different CPU cores at varying speeds, padata reassembles them on the sequential stage (bound to a specific CPU per peer) strictly in their original order.

The final steps take place here:
1. **Replay protection**: final check and shift of the sliding `nonce8` window.
2. **State update**: records the session's last activity timestamp. For keepalive packets, processing ends here - they are not passed to the networking stack.
3. **Delivery to the stack via NAPI**: valid payload packets are placed into the peer's dedicated inbound ring, after which a NAPI poll is scheduled. In the poll handler, packets are dequeued from the ring, the in-flight packet counter is released, and the traffic is passed into the Linux networking stack as regular inbound traffic from the `tunstar` virtual adapter.

## Multithreading and Memory Management

Like the TX pipeline, the RX Pipeline is built around zero-copy principles and lock-free execution on the hot path:

- **Buffer-level zero-copy**: stripping the protocol header, decryption, and padding trimming operate directly on the original kernel packet buffer (`sk_buff`) without allocating new memory for the payload.
- **Lock-free hot path**: session lookups and preliminary `nonce8` checks operate via RCU, atomic reference counters, `seqcount`, and lock-free ring buffers.
- **Fast context allocation**: control structures for padata jobs are allocated from a preallocated slab cache aligned to CPU cache lines.
- **In-flight packet tracking**: a dedicated per-CPU counter tracks all packets inside the pipeline. When stopping the adapter, the module reliably drains all rings and waits for every packet to finish processing, eliminating race conditions and memory leaks.
- **Resource isolation**: each peer has its own padata instance, dedicated inbound packet ring, and dedicated NAPI context - peers do not interfere with one another.

