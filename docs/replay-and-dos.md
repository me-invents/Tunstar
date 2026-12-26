# Replay and DoS Attack Protection

In Tunstar, protection against packet replay attacks and resource exhaustion under flood (DoS attacks) is built directly into the protocol's cryptographic pipeline. Its goal is to ensure that no intercepted packet is ever processed twice and that junk traffic does not overload the CPU.

The mechanism is split into two parts:
- **For transport traffic (and keepalive)**: each session maintains an independent sliding-window nonce filter with pre-filtering prior to cryptography.
- **For handshake messages**: monotonic TAI64N timestamp validation and a strict processing queue limit are used.

## Why This Is Needed

Without this protection, an attacker could:
- intercept a legitimate UDP packet, store it, and replay it later to break protocol logic or trigger duplicate operations inside the tunnel;
- flood a node with replays, forged headers, or a stream of handshake requests to crowd out legitimate traffic or exhaust CPU resources on heavy cryptography.

## How the `nonce8` Counter Works

Each outbound transport or keepalive packet is assigned a unique sequence number `nonce8` - a 64-bit counter initialized to zero when the session is created. Within a single session, it increases monotonically and takes only positive values (`>= 1`). 64 bits is more than enough: exhausting this counter during a session's lifetime is physically impossible. Any repeated occurrence of an already accepted `nonce8` value is treated as an attack or fault and unconditionally dropped.

### Position in the Header and Binding to Cryptography

The `nonce8` field is transmitted in plaintext inside the 36-byte transport packet header (in little-endian byte order):

- `pkt_type` (4 bytes)
- `session_id` (8 bytes)
- `nonce8` (8 bytes)
- `auth_tag` (16 bytes)

At the same time, `nonce8` is not just a counter - it directly participates in cryptography. As part of the first 20 bytes of the header (`pkt_type` + `session_id` + `nonce8`), together with the encrypted payload, it is fed into the authentication function to compute and verify the 16-byte `auth_tag`.

> **Why this matters:** if an attacker alters the `nonce8` field in an intercepted packet, the cryptographic context changes. Authenticity verification via `auth_tag` will fail before the packet ever reaches the filter state update.

## Sliding Window Model

In real networks, packets frequently arrive out of order due to jitter, load balancing, or route changes (e.g., `100, 101, 102` are sent, but `101, 100, 102` are received). Simply requiring `in_nonce8 > in_nonce8_max` would drop a large amount of legitimate traffic.

To properly accept out-of-order packets, each active session maintains a nonce filter:
- `in_nonce8_max` - the highest packet sequence number that has passed authentication;
- a **2048-bit bitmap**, where bit `0` corresponds to `in_nonce8_max`, and bit `diff` corresponds to `in_nonce8_max - diff`.

```text
in_nonce8_max      <── bit 0 (most recent authenticated packet)
in_nonce8_max - 1  <── bit 1
in_nonce8_max - 2  <── bit 2
...
```

A **2048-packet** window allows surviving even heavy traffic reordering without false positives.

### How Incoming Packets Are Classified

Upon receiving a packet with sequence number `in_nonce8` (where `diff = in_nonce8_max - in_nonce8`), four scenarios are possible:

1. **New packet (`in_nonce8 > in_nonce8_max`)**:
   - The bitmap is shifted left by `in_nonce8 - in_nonce8_max` (clamped to the window size to prevent overflow when shifting by very large deltas).
   - `in_nonce8_max = in_nonce8` is updated, and bit `0` in the bitmap is set to `1`.
2. **Out-of-order packet (`in_nonce8 <= in_nonce8_max`, `diff < 2048`, bit `diff` is clear)**:
   - The packet is accepted, and the bit at position `diff` is marked as used.
3. **Duplicate packet (`in_nonce8 <= in_nonce8_max`, `diff < 2048`, bit `diff` is already set)**:
   - The packet is dropped as a duplicate.
4. **Stale or invalid packet (`diff >= 2048` or `in_nonce8 == 0`)**:
   - The packet falls outside the left edge of the window and is dropped.

## Two-Stage Validation and Window-Shift Protection

Because encryption in Tunstar is parallelized across CPU cores via padata, nonce validation is split into two stages to avoid wasting CPU cycles on junk and prevent race conditions.

### 1. Preliminary Check (Fast-Path Before padata)
Executed immediately upon packet arrival - before queuing into padata and before heavy cryptography.
- Reading `in_nonce8_max` and the bitmap is lock-free, and the window state is not modified.
- This step immediately drops packets with `in_nonce8 == 0`, obvious duplicates, and packets older than 2048 positions (protecting against replay CPU floods).

### 2. Final Check
Executed on the sequential stage of padata - **strictly after** successful decryption and `auth_tag` verification.
- Under a `seqcount` lock, packet validity is finally verified (catching duplicates that may have passed the preliminary check concurrently on different cores), `in_nonce8_max` is updated, and the bitmap is shifted.

> **DoS protection against window shifting:** if the window were shifted before verifying `auth_tag`, an attacker could send a forged packet with a huge `nonce8` and evict all legitimate packets from the window in a single blow. In Tunstar, the filter state changes only after cryptographic proof of packet authenticity.

## Handshake Message Protection

Handshake packets do not use a sliding window - instead, time-based validation is applied:
- A 12-byte **TAI64N** timestamp (`2^62 + 10 + tv_sec`, with nanoseconds masked by `0xfff00000U` to ~1 ms granularity) is placed inside the encrypted body of the handshake message.
- After `auth_tag` verification, the incoming packet's timestamp is compared against the latest timestamp previously accepted from that peer.
- If an older or identical timestamp arrives, the packet is dropped. If the timestamp is newer, the handshake is accepted and the peer's latest timestamp is updated.

### Handshake Traffic Throttling (DoS Protection)

Tunstar uses a bounded queue for processing incoming handshake packets. When the queue is full, new handshake requests are simply dropped. This protects the kernel from CPU exhaustion caused by asymmetric cryptography during a flood.

*Current trade-off:* while the server will not crash under attack, during a heavy flood a legitimate peer may have difficulty getting through a saturated queue. Future versions plan to introduce a smarter handshake protection mechanism (such as a cookie challenge under load).

