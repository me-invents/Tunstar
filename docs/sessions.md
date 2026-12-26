# Session Lifecycle and Rotation

In Tunstar, sessions are created to exchange encrypted traffic. Each session stores directional symmetric keys, a replay-protection filter, and other metadata. A session is established through a handshake exchange.

Session management is designed so that session lookup on the hot path (when receiving and transmitting traffic) runs in constant O(1) time without locks, while scheduled key rotation happens seamlessly without packet loss.

## Session Table and O(1) Addressing

A single flat session table is allocated for the entire virtual adapter (**3 slots per peer**), and each session is assigned a unique 64-bit local identifier `session_in_id` upon creation.

Both the session's slot position in the table and a generation counter are encoded into this identifier, providing two key advantages on the hot path:
1. **Instant O(1) lookup**: when receiving a transport packet, the target table slot is accessed directly without scanning, linked lists, or hash tables.
2. **Collision protection upon slot reuse**: when an old session is removed and a new one is written into the same slot, the monotonically increasing generation counter ensures that delayed packets from the previous session will not match the full 64-bit ID and are guaranteed to be dropped.

## Three Slots per Peer and Seamless Rotation

Having exactly three slots per peer allows holding up to three sessions in different roles simultaneously:
- **Current session (`current`)**: the primary active session through which all outbound traffic for the peer is sent and the main inbound stream is received.
- **Previous session (`previous`)**: the prior active session. It remains in the table for a short period after rotation to receive and decrypt packets sent by the peer prior to the key change that were delayed in the network.
- **Handshake session (`handshake`)**: a new session created for initial connection setup or scheduled key rotation. While the handshake is in progress, it is not considered active and is not used to carry user traffic.

### How Session Shifting Works

As soon as the handshake completes successfully, session rotation is performed:

```text
[handshake] <── becomes the new current (all new TX traffic goes here)
    │
    v
[current]   <── becomes previous (continues accepting delayed packets)
    │
    v
[previous]  <── evicted and deleted
```

The shift is performed atomically under RCU: first the `previous` pointer is updated to `current`, then `current` is updated to the new session from `handshake`, and the `handshake` slot is cleared. Because of this ordering, the outbound traffic path never sees a `NULL` pointer for even an instant and switches to the new keys without interruption.

## Session Lifecycle

### 1. When a New Session Is Created
A new session is always created in the `handshake` slot in one of two cases:
- **Outbound handshake**: outbound traffic arrives for a peer, but no active session exists yet (or it is time for a scheduled rotation). *Important:* a node can initiate the initial connection (when no sessions exist yet) only if a static `endpoint` is configured for the peer - otherwise, the node simply does not know where to send the first request.
- **Inbound handshake**: a valid handshake request arrives from a peer to establish or refresh a session.

### 2. Connection Setup and Rotation Trigger
- **On outbound handshake (initiator)**:
  - The initiator sends a handshake request and waits for a response. If no response arrives, a bounded number of retries is performed with intervals (a random jitter is added before the final attempt to break potential simultaneous handshake collisions). If all attempts are exhausted without a response, the peer is considered unreachable or offline: the handshake is aborted, sessions are removed, and the peer's pending packet queue is flushed.
  - As soon as the response is received and verified, **rotation happens immediately**: the `handshake` session becomes active (`current`), and the initiator immediately transmits any queued packets. For the responder, the first such packet acts as the rotation trigger. If the data queue is empty (for example, during a scheduled rekey, when traffic prior to rotation was flowing over the active session and did not accumulate in the queue), the initiator sends a single keepalive so the responder activates the new session sooner. Even if this keepalive is lost in transit, nothing breaks - the responder's session will activate upon receiving the first regular data packet or simply refresh on the next scheduled rekey.
- **On inbound handshake (responder)**:
  - The responder derives the keys and sends a handshake response, but leaves the new session in a state awaiting confirmation: outbound traffic continues using the previous session, while this new session is already capable of receiving and decrypting inbound packets under the new keys.
  - **Rotation happens only after receiving the first legitimate packet** from the initiator (data or keepalive), decrypted and authenticated under the new keys. This guarantees that the initiator actually received the response and switched to the new session.

### 3. Lifetime and Scheduled Rotation (Rekey)
Each session has a bounded lifetime:
- **Initiator**: as the session approaches the end of its lifetime, the initiator automatically starts a new outbound handshake for scheduled key rotation (rekey) without waiting for the link to drop.
- **Responder**: retains the session for its lifetime plus a brief grace period (to give the initiator a window to perform rekey). If key rotation has not occurred by the time this period expires, the responder clears the sessions.

Thus, once established, a connection is maintained automatically through regular rekey cycles. At the same time, nothing prevents the responder from taking the initiative at any moment and sending a handshake request itself (for example, after rebooting its machine).

## Synchronization and Safe Memory Reclamation

All session operations on the hot path (RX and TX) are lock-free:
- **RCU reads and reference counting**: packet processing threads read the session pointer under RCU and atomically increment its reference counter. If the session is already marked for deletion, the counter will not increment and the packet is safely dropped.
- **Deferred deletion**: once the last reference to a session is released (all parallel padata threads have finished processing its packets), actual memory freeing is deferred until all active RCU critical sections complete.
- **Key zeroing**: before returning memory to the system, the entire session structure is zeroed out so that symmetric keys do not linger in kernel RAM.

