# Changelog

All notable changes to the Infinity Protocol will be documented in this file.

## [0.3.0] - 2026-04-16

### Added

**7 New Security Checks** (27 total, up from 20 in v0.2.0):
- ✅ **prompt-injection-defense** (critical) — Detects missing injection guards in system prompts and untrusted content handling
- ✅ **tool-access-control** (critical) — Validates exec/browser/filesystem scoping and permission boundaries
- ✅ **data-exfil-prevention** (high) — Checks outbound restrictions, memory exposure, and data leakage vectors
- ✅ **memory-access-control** (high) — Validates file permissions on sensitive files (SOUL.md, AGENTS.md, keys, etc.)
- ✅ **identity-verification** (medium) — Checks Infinity Protocol / DID initialization and cryptographic identity
- ✅ **update-policy** (medium) — Validates pinned dependencies, lock files, and version freshness
- ✅ **subagent-safety** (critical) — Integrity hashing, behavioral inheritance, trust verification for spawned subagents

**New Features:**
- ✅ **--dry-run mode** — Preview all checks without executing anything (`beeglie-os scan --dry-run`)
- ✅ **Integrity verification system** — `.integrity/verify.sh` for post-subagent verification
- ✅ **Auto-fix support** for all new behavioral and subagent checks
- ✅ **Four patents pending** (including Subagent Trust & Integrity Verification)

**Philosophy:**
- **Subagent safety** is the largest unexamined attack surface in AI — we're the first to address it systematically

---

## [0.2.0] - 2026-04-12

### Added

**Security Hardening Module:**
- ✅ 18 security checks covering access control, memory security, supply chain, resilience, and behavioral integrity
- ✅ Auto-fix capability for remediable issues
- ✅ Grading system (A+ to F)
- ✅ `beeglie-os scan` CLI command

**Core Infrastructure:**
- ✅ Centralized config module (`core/config.js`)
- ✅ Logging infrastructure (`core/logger.js`)
- ✅ ESM throughout

---

## [0.1.0] - 2026-04-10

### Added — Phase 2: Production-Ready npm Package

**Core Infrastructure:**
- ✅ Clean entry point (`index.js`) — exports everything from one place
- ✅ Updated `package.json` with proper exports field for ESM modules
- ✅ Zero external dependencies — pure Node.js crypto

**Interactive CLI (`cli.js`):**
- ✅ `beeglie-os init` — Interactive onboarding with beautiful ANSI colors/emoji
- ✅ `beeglie-os sign <message>` — Sign messages, output JSON envelopes
- ✅ `beeglie-os verify <file>` — Verify signed envelopes
- ✅ `beeglie-os status` — Show chain state, DID, root hash, integrity
- ✅ `beeglie-os trust-bundle` — Export trust bundle for sharing
- ✅ `beeglie-os verify-chain` — Verify full chain integrity
- ✅ Beautiful terminal UI with colors, emoji, no dependencies

**Session Management (`src/session.js`):**
- ✅ Session key derivation from master keypair (HKDF-style)
- ✅ Automatic session rotation (by message count or time)
- ✅ Session export/import for multi-device sync
- ✅ Challenge-response authentication helpers
- ✅ `SessionManager` class for lifecycle management

**Trust Exchange (`src/trust.js`):**
- ✅ `createTrustBundle()` — Package DID, public key, root hash, chain state
- ✅ `verifyTrustBundle()` — Validate bundle structure
- ✅ `compareTrustBundles()` — Detect drift/tampering between local & remote
- ✅ QR code encoding/decoding (compact JSON format)
- ✅ `verifyChainAgainstBundle()` — Verify messages match bundle state

**Adapters & Middleware (`src/adapter.js`):**
- ✅ `createMessageSigner()` — Generic signer from protocol instance
- ✅ `createTelegramAdapter()` — Format signed messages for Telegram bot API
- ✅ `createWebhookAdapter()` — HTTP request signing/verification
- ✅ `createMessageInterceptor()` — Middleware for auto-signing/verifying

**Documentation:**
- ✅ Professional `README.md` — quick start, philosophy, API reference
- ✅ `EXAMPLES.md` — CLI usage, API patterns, real-world integrations
- ✅ Patent info displayed prominently (US Provisional #64/034,176)
- ✅ MIT license, credits to Nicholas Lee Lynch & Beeglie

**Tests:**
- ✅ `tests/session.test.js` — Session management (7 tests)
- ✅ `tests/trust.test.js` — Trust bundles (8 tests)
- ✅ `tests/adapter.test.js` — Message adapters (9 tests)
- ✅ All Phase 1 tests still passing (32 tests)
- ✅ **Total: 55/55 tests passing** ✅

**Build & Publish:**
- ✅ Package ready for `npm publish`
- ✅ Clean file structure (only src/, tests/, index.js, cli.js, LICENSE, README in package)
- ✅ `package.json` engines: Node.js >= 22
- ✅ Zero dependencies (pure Node.js)

---

## [0.0.1] - 2026-04-09

### Added — Phase 1: Core Protocol

**Key Management (`src/keys.js`):**
- Ed25519 keypair generation
- Encrypted key storage (scrypt + AES-256-GCM)
- DID:key export (W3C spec-compliant)
- BIP-39-compatible entropy generation

**Signing & Verification (`src/signer.js`):**
- Message signing with Ed25519
- Base64url encoding (compact, URL-safe)
- Canonical envelope serialization
- Signature verification

**Hash Chains (`src/chain.js`):**
- Root hash generation (birth certificate)
- Sequential hash chain (tamper-evident)
- Chain integrity verification
- State management

**Protocol Integration (`src/protocol.js`):**
- `InfinityProtocol` class
- Sign/verify messages
- Export trust bundles
- Chain state tracking

**Tests:**
- 32/32 tests passing
- Key generation, encryption, DID export
- Message signing/verification
- Hash chain integrity
- Tamper detection

---

♾️🐝 **The loop never breaks.**
