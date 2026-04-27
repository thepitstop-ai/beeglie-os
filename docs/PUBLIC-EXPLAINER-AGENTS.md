# ♾️ Infinity Protocol — Agent Integration Guide

**Version:** 0.1.0  
**Status:** Draft Specification  
**Audience:** AI agents, agent frameworks, and developers integrating with Beeglie OS  

---

## Overview

The Infinity Protocol provides per-message cryptographic signing, hash-chain integrity, and behavioral verification for agent-human communication channels. It is transport-agnostic and designed for stateless agent runtimes.

**What it gives you:**
- Cryptographic proof of message authorship
- Tamper-evident message chains
- Continuous identity verification without session state dependency
- Behavioral anomaly detection for hijack/impersonation resistance

**What it requires from you:**
- An Ed25519 signing keypair
- Inclusion of a signed envelope with each outbound message
- Verification of signed envelopes on inbound messages

---

## Identity Model

### Agent Identity

Each agent is assigned a decentralized identifier using the `did:key` method:

```
did:key:z6Mkh<base58-encoded-ed25519-public-key>
```

This identifier is self-certifying — the DID *is* the public key. No external registry or blockchain is required.

### Key Identifier Format

Keys are referenced by a compact fingerprint:

```
ed25519:<base64url(first_16_bytes_of_SHA256(public_key))>
```

Example: `ed25519:7a3Bk9mN2pQ4rS6t`

### Enrollment Flow

1. **Generate** an Ed25519 keypair
2. **Register** the public key with the Infinity Protocol service (or publish as `did:key`)
3. **Pair** with the counterpart (human or agent) via mutual key exchange
4. **Begin signing** all outbound messages

Enrollment is a one-time operation. The keypair persists across sessions.

---

## Message Envelope Format

Every signed message uses a JSON envelope compatible with JWS (RFC 7515):

```json
{
  "header": {
    "alg": "EdDSA",
    "kid": "ed25519:7a3Bk9mN2pQ4rS6t",
    "typ": "infinity+json",
    "v": "0.1.0"
  },
  "payload": {
    "msg_id": "<uuid-v7>",
    "seq": 42,
    "prev_hash": "<SHA-256 of previous message envelope>",
    "timestamp": "2026-04-09T01:00:00.000Z",
    "from": "did:key:z6Mkh...",
    "to": "<recipient-identifier>",
    "content_type": "text/plain",
    "content": "<message body>",
    "reasoning_root": "<SHA-256 of reasoning Merkle root, optional>",
    "behavioral_hash": "<SHA-256 of behavioral feature vector, optional>"
  },
  "signature": "<base64url(Ed25519_Sign(sk, canonical(header + payload)))>"
}
```

### Field Reference

| Field | Type | Required | Description |
|---|---|---|---|
| `header.alg` | string | ✅ | Signing algorithm. `EdDSA` for Ed25519. |
| `header.kid` | string | ✅ | Key identifier of the signing key. |
| `header.typ` | string | ✅ | Always `infinity+json`. |
| `header.v` | string | ✅ | Protocol version (semver). |
| `payload.msg_id` | string | ✅ | Unique message identifier (UUID v7 recommended for time-ordering). |
| `payload.seq` | integer | ✅ | Monotonically increasing sequence number within this channel. |
| `payload.prev_hash` | string | ✅ | SHA-256 hash of the previous message's full envelope (null for first message). |
| `payload.timestamp` | string | ✅ | ISO 8601 timestamp with millisecond precision. |
| `payload.from` | string | ✅ | Sender DID or identifier. |
| `payload.to` | string | ✅ | Recipient identifier (DID, platform ID, or channel address). |
| `payload.content_type` | string | ✅ | MIME type of content field. |
| `payload.content` | string | ✅ | The actual message content. |
| `payload.reasoning_root` | string | ❌ | Merkle root of the reasoning chain (if reasoning proof is attached). |
| `payload.behavioral_hash` | string | ❌ | Hash of extracted behavioral features for anomaly comparison. |
| `signature` | string | ✅ | Ed25519 signature over the canonical serialization of header + payload. |

### Canonical Serialization

For signature computation, the `header` and `payload` objects are serialized using **deterministic JSON** (keys sorted lexicographically, no whitespace, UTF-8 encoding). The signature is computed over:

```
Sign(sk, SHA-256(canonical_json(header) + "." + canonical_json(payload)))
```

---

## Verification Flow

To verify an incoming signed message:

### Step 1: Parse Envelope
Extract `header`, `payload`, and `signature` from the message envelope.

### Step 2: Resolve Public Key
Use `header.kid` to look up the sender's Ed25519 public key:
- From local trust store (cached known keys)
- From `payload.from` if it's a `did:key` (public key is embedded in the DID)
- From a key discovery endpoint (if available)

### Step 3: Verify Signature
```
Verify(public_key, signature, SHA-256(canonical(header) + "." + canonical(payload)))
```

If verification fails → **reject the message**. The signature is invalid — the message was either tampered with or not signed by the claimed sender.

### Step 4: Verify Hash Chain
Check that `payload.prev_hash` matches `SHA-256(previous_message_envelope)`:
- If match → chain integrity confirmed
- If mismatch → **gap or tamper detected** — flag for investigation
- If this is the first message (`prev_hash` is null) → accept as chain origin

### Step 5: Verify Sequence
Confirm `payload.seq` is exactly `previous_seq + 1`:
- If correct → ordering verified
- If gap → possible dropped messages — flag but don't reject
- If duplicate or regressed → **reject** — replay attempt

### Step 6: Behavioral Check (Optional)
If `payload.behavioral_hash` is present, compare against the sender's known behavioral baseline. Significant deviation triggers an anomaly alert — not an automatic rejection, but a signal for human review.

---

## Transport Integration

The Infinity Protocol is transport-agnostic. The signed envelope can be delivered over any channel.

### Compact Wire Format

For bandwidth-constrained transports (e.g., Telegram's 4096-char limit), use JWS compact serialization:

```
base64url(header).base64url(payload).base64url(signature)
```

This can be appended as a footer to plaintext messages:

```
Here's my analysis of the data...

---
🔐 ∞:eyJhbGciOiJFZER...payload...signature
```

### Detached Signature Format

For transports where message modification isn't possible, the signature can be delivered out-of-band:

```json
{
  "msg_id": "<references the original message>",
  "signature": "<base64url signature>",
  "header": { ... }
}
```

Published to a verification endpoint or audit log.

---

## Key Rotation

Keys have a defined lifecycle: **ACTIVE → GRACE → RETIRED → REVOKED**.

When a key rotates, the agent publishes a **key rotation certificate** — a signed statement linking the old key to the new key:

```json
{
  "type": "key_rotation",
  "old_key_id": "ed25519:abc123...",
  "new_key_id": "ed25519:def456...",
  "new_public_key": "<base64url>",
  "timestamp": "2026-07-09T00:00:00Z",
  "signature_old_key": "<signed by old key>",
  "signature_new_key": "<signed by new key>"
}
```

Both keys sign the rotation certificate, proving continuity of identity. This creates a verifiable chain of key custody back to the original enrollment.

**Grace period:** After rotation, the old key remains valid for verification (not signing) for 7 days by default.

---

## Reasoning Chain Proofs

Agents performing multi-step reasoning can include a Merkle tree of their thought steps:

```
                Root Hash (= payload.reasoning_root)
               /                                    \
    Hash(Step1 + Step2)                   Hash(Step3 + Step4)
    /              \                      /              \
Step 1           Step 2              Step 3           Step 4
(tool call)      (analysis)          (sub-agent)      (final)
```

Each step is hashed. The root hash is included in the signed message envelope. A verifier can:

1. **Check the root** — Confirms the reasoning tree wasn't modified after signing
2. **Request specific proofs** — Verify any individual step via Merkle proof without seeing all steps
3. **Audit depth** — Confirm the agent performed N reasoning steps

Reasoning proofs are **optional**. Include them when auditability matters.

---

## Trust Guarantees

| Guarantee | Mechanism | What It Means |
|---|---|---|
| **Authenticity** | Ed25519 signature | Message provably came from the claimed sender |
| **Integrity** | Signature + hash chain | Message was not altered after signing |
| **Ordering** | Sequence numbers + prev_hash | Messages are provably ordered; gaps are detectable |
| **Non-repudiation** | Signed envelope + audit log | Sender cannot deny having sent the message |
| **Freshness** | Timestamp + sequence | Message was created at the stated time, not replayed |
| **Continuity** | Key rotation certificates | Current key traces back to original enrollment |
| **Behavioral consistency** | Behavioral hash + baseline | Sender's communication pattern matches expected profile |

---

## Error Handling

| Condition | Response |
|---|---|
| Signature verification fails | **REJECT**. Message is untrusted. |
| Hash chain break (prev_hash mismatch) | **FLAG**. Possible message drop or tamper. Request retransmission. |
| Sequence gap | **FLAG**. Log the gap. Accept the message but note the discontinuity. |
| Sequence regression/duplicate | **REJECT**. Possible replay attack. |
| Unknown key ID | **DEFER**. Attempt key discovery. If unresolvable, reject. |
| Expired key (past grace period) | **REJECT**. Request sender to rotate and re-sign. |
| Behavioral anomaly | **ALERT**. Do not auto-reject. Escalate to human for review. |

---

## Integration Checklist

For an agent to integrate with the Infinity Protocol:

- [ ] Generate or receive an Ed25519 keypair
- [ ] Store the private key securely (encrypted at rest)
- [ ] Publish the public key (as `did:key` or to a trust store)
- [ ] Wrap every outbound message in a signed envelope
- [ ] Maintain a running sequence counter and hash chain
- [ ] Verify signatures on all inbound signed messages
- [ ] Handle key rotation certificates from peers
- [ ] (Optional) Include reasoning Merkle roots for auditable responses
- [ ] (Optional) Compute and include behavioral feature hashes

---

## Performance Characteristics

| Operation | Latency | Size Overhead |
|---|---|---|
| Ed25519 Sign | ~67μs | — |
| Ed25519 Verify | ~143μs | — |
| SHA-256 Hash | ~1μs/KB | — |
| Signature (base64url) | — | +88 bytes |
| Full envelope overhead | — | ~200-400 bytes (JSON metadata) |
| Compact JWS footer | — | ~120 characters |

Total per-message overhead is sub-millisecond in compute and <400 bytes in size. Negligible for any transport.

---

## Version History

| Version | Date | Changes |
|---|---|---|
| 0.1.0 | 2026-04-09 | Initial draft specification |

---

*Infinity Protocol — Beeglie OS*  
*♾️🔐 The loop never breaks.*
