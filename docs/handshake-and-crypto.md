# Handshake and Cryptography

In Tunstar, establishing a secure session relies on a single round-trip exchange of two messages - a **handshake request** (from the initiator) and a **handshake response** (from the responder).

The cryptographic scheme is based on the X25519 protocol combining three shared secrets (`es`, `ss`, `ee`), which provides mutual authentication, initiator identity hiding, and Perfect Forward Secrecy (PFS).

## Cryptographic Primitives and Secrets

Three types of X25519 shared secrets are used during the handshake:
- **Secret `es`** (ephemeral-static) - computed between the initiator's ephemeral key and the responder's static public key. Protects sensitive fields of the first packet (including the initiator's public key).
- **Secret `ss`** (static-static) - computed between the static keys of both parties. It is constant for each pair of peers and therefore precomputed when loading the configuration. Proves the sender's authenticity starting from the very first packet.
- **Secret `ee`** (ephemeral-ephemeral) - computed between the ephemeral keys of both parties. Provides Perfect Forward Secrecy (PFS): even if static keys are compromised in the future, captured traffic from past sessions cannot be decrypted.

### Key Domain Separation

In Tunstar, encryption (ChaCha20) and authentication tag calculation (BLAKE2s) use **independent keys** at every stage, and one-time handshake keys are used with a fixed zero nonce. Unlike transport packets (which use *Encrypt-then-MAC*), handshake messages follow a **MAC-then-Encrypt** scheme: the authentication tag is computed over the unencrypted packet data, after which specific confidential blocks are encrypted.

To completely eliminate reuse of a `(key, zero nonce)` pair and context overlap between protocol stages, when deriving each key via KDF from the base secrets, a **unique purpose identifier (domain label)** is mixed in:
1. Handshake request authentication key - derived from `(es, ss)`.
2. Handshake request encryption key - derived from `(es)`.
3. Handshake response authentication key - derived from `(es, ss, ee)`.
4. Handshake response encryption key - derived from `(es, ss, ee)`.
5. Tunnel authentication key in the *initiator -> responder* direction - derived from `(es, ss, ee)`.
6. Tunnel encryption key in the *initiator -> responder* direction - derived from `(es, ss, ee)`.
7. Tunnel authentication key in the *responder -> initiator* direction - derived from `(es, ss, ee)`.
8. Tunnel encryption key in the *responder -> initiator* direction - derived from `(es, ss, ee)`.

## Step 1: Creating the Handshake Request (Initiator)

1. **Session creation and ephemeral key generation**: the initiator creates a new session and generates a one-time X25519 key pair (ephemeral private and ephemeral public keys).
2. **Computing secrets and keys**:
   - Using its ephemeral private key and the responder's static public key, secret `es` is computed.
   - The precomputed secret `ss` (between the static keys of both parties) is retrieved.
   - Two independent keys are derived via KDF: the request authentication key from `(es, ss)` and the request encryption key from `(es)`.
3. **Authentication and encryption (MAC-then-Encrypt)**:
   - First, a 16-byte tag (BLAKE2s) is calculated using the request authentication key over the entire unencrypted packet (packet type, session ID, initiator's ephemeral public key, initiator's static public key, and current TAI64N timestamp).
   - Next, using the stream cipher (ChaCha20 with a zero nonce) and the request encryption key, a 44-byte block containing the initiator's static public key (32 bytes) and the TAI64N timestamp (12 bytes) is encrypted.
4. **Saving state and sending**:
   - The initiator stores its ephemeral private key and computed secrets `(es, ss)` in the handshake state.
   - The newly created session transitions to waiting for a response, and the request is sent to the responder.

## Step 2: Parsing the Handshake Request (Responder)

1. **Extracting plaintext fields**: the responder reads the initiator's ephemeral public key from the packet header.
2. **Decrypting identification fields (secret `es`)**:
   - Using its static private key and the received initiator ephemeral public key, the responder computes secret `es`, derives the request encryption key, and decrypts the 44-byte block with a zero nonce.
3. **Peer identification**:
   - The initiator's static public key is extracted from the decrypted data.
   - A peer lookup is performed in the table using this key. If the peer is not found, the packet is dropped.
4. **Verifying authenticity and integrity (secrets `es, ss`)**:
   - The precomputed secret `ss` for this peer is retrieved, and the request authentication key is derived via KDF from `(es, ss)`.
   - The 16-byte authentication tag is verified against the reconstructed unencrypted representation of the packet. If the tag does not match (the packet was forged or the sender does not possess the corresponding private key), the packet is dropped.
5. **Replay protection and endpoint update**:
   - The TAI64N timestamp is extracted from the decrypted data and checked to be strictly greater than the last timestamp accepted from this peer. If not, the packet is dropped.
   - The latest timestamp and the peer's current external endpoint are updated if it has changed (at this stage, the packet is already cryptographically authenticated, preventing address spoofing).
6. **Saving state**:
   - The responder temporarily saves the initiator's ephemeral public key and secrets `(es, ss)`, then immediately proceeds to construct the response.

## Step 3: Constructing the Handshake Response (Responder)

1. **Session creation and ephemeral key generation**: the responder creates a new session and generates its own one-time X25519 ephemeral key pair.
2. **Computing secret (secret `ee`)**:
   - Using its ephemeral private key and the initiator's ephemeral public key, secret `ee` is computed.
   - The responder now possesses the full triplet of secrets `(es, ss, ee)`.
3. **Authentication and encryption of the response (MAC-then-Encrypt)**:
   - Two independent keys are derived from `(es, ss, ee)` via KDF with distinct domain labels: the response authentication key and the response encryption key.
   - The responder populates the response packet fields, after which a 16-byte tag (BLAKE2s) is calculated using the response authentication key over the entire unencrypted packet (packet type, local and remote session IDs, responder's ephemeral public key, and current TAI64N timestamp).
   - Then, the block containing the TAI64N timestamp (12 bytes) is encrypted with the stream cipher (ChaCha20 with a zero nonce) using the response encryption key.
4. **Session activation and memory zeroing**:
   - From the same `(es, ss, ee)` triplet, four transport keys are derived via KDF with their respective domain labels: an `(encryption, authentication)` pair for receiving from the initiator and an `(encryption, authentication)` pair for transmitting to the initiator.
   - The keys are written into the new session, and it transitions to waiting for the first data packet.
   - Intermediate secrets and temporary handshake keys are wiped from memory, and the response packet is sent to the initiator.

## Step 4: Parsing the Handshake Response (Initiator)

1. **Session lookup and key extraction**: using the request session ID, the initiator locates the pending session and extracts the responder's ephemeral public key from the packet header.
2. **Computing secret (secret `ee`)**:
   - Using its saved ephemeral private key and the received responder ephemeral public key, secret `ee` is computed, forming the full `(es, ss, ee)` triplet.
3. **Decryption and authenticity verification**:
   - From `(es, ss, ee)` with the corresponding domain labels, the response encryption key and response authentication key are derived.
   - First, the 12-byte block containing the TAI64N timestamp is decrypted using a zero nonce.
   - Next, the 16-byte authentication tag is verified against the reconstructed unencrypted packet. If verification fails, the packet is dropped.
   - The TAI64N timestamp is verified to be strictly greater than the last timestamp accepted from this peer.
   - The latest timestamp and the peer's current external endpoint are updated if it has changed (the packet is cryptographically authenticated at this point).
4. **Session activation and memory zeroing**:
   - From `(es, ss, ee)`, four transport keys (for receive and transmit) are derived via KDF with their respective domain labels.
   - The new session becomes active for receiving and transmitting traffic (shifting the previous active session into the backup slot), and all packets queued for this peer are immediately sent into the tunnel.
   - Intermediate secrets and temporary handshake keys are wiped from memory.

## Architectural Advantages of the Scheme

- **Minimal heavy cryptography**: since the static secret `ss` is computed once when adding a peer, each handshake requires only **two X25519 ECDH operations** per side (`es` and `ee`).
- **Strict key isolation**: separate keys for encryption and authentication combined with domain separation in the KDF eliminate any key-reuse attacks with a zero nonce.
- **First-packet protection**: the `es + ss` combination allows the responder to authenticate the initiator and drop forged requests before generating its own ephemeral keys.
- **Identity hiding**: the initiator's static public key is never transmitted in plaintext over the network - a passive observer sees only one-time ephemeral keys.

