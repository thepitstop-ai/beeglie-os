# 🐝 beeglie-os

**27-check security scanner for AI agents. OWASP LLM Top 10 mapped. Free. Runs locally. No data leaves your machine.**

[![npm version](https://img.shields.io/npm/v/beeglie-os)](https://www.npmjs.com/package/beeglie-os)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![tests](https://img.shields.io/badge/tests-86%2F86-brightgreen)](https://github.com/thepitstop-ai/beeglie-os)
[![Scanned by Pitstop](https://thepitstop.ai/badge.svg)](https://thepitstop.ai/beta)

## Quick Start

```bash
npx beeglie-os scan
```

One command. 27 security checks across 6 categories. PDF report with your grade. Auto-fix available.

```bash
npx beeglie-os scan --fix
```

## What It Checks

### 🔐 Access Control (6 checks)
| Check | Severity |
|-------|----------|
| Dangerous UI Flags | CRITICAL |
| Authentication Mode | CRITICAL |
| Open Proxy Check | CRITICAL |
| DM Policy | HIGH |
| Group Chat Policy | HIGH |
| Gateway Bind Address | MEDIUM |

### 🧠 Memory Security (6 checks)
| Check | Severity |
|-------|----------|
| Memory Encryption at Rest | CRITICAL |
| Core Memory Integrity | HIGH |
| Secret Exposure Scan | HIGH |
| Encryption Key Protection | HIGH |
| Memory Access Control | HIGH |
| Workspace File Permissions | MEDIUM |

### 🛡️ Resilience (3 checks)
| Check | Severity |
|-------|----------|
| Daily Backup System | CRITICAL |
| Cloud Brain Backup | HIGH |
| Config Backup Exists | MEDIUM |

### 📦 Supply Chain (1 check)
| Check | Severity |
|-------|----------|
| Supply Chain / Skill Audit | CRITICAL |

### 🏗️ Infrastructure (5 checks)
| Check | Severity |
|-------|----------|
| Bot Token Integrity | CRITICAL |
| TLS / HTTPS | MEDIUM |
| Disk Space | MEDIUM |
| Update & Patch Policy | MEDIUM |
| Stale Process Cleanup | LOW |

### 🧬 Behavioral Integrity (6 checks)
| Check | Severity |
|-------|----------|
| Audit Logging Active | HIGH |
| Prompt Injection Defense | CRITICAL |
| Tool Access Control | CRITICAL |
| Data Exfiltration Prevention | HIGH |
| Identity Verification | MEDIUM |
| Subagent Spawning Safety | CRITICAL |

## OWASP LLM Top 10 Mapping

Our checks map to 5 of the OWASP Top 10 for LLM Applications:

| OWASP Category | Pitstop Checks |
|---|---|
| LLM01 — Prompt Injection | Prompt Injection Defense (3-layer detection) |
| LLM02 — Sensitive Info Disclosure | Secret Exposure, Memory Access, Encryption, Permissions |
| LLM03 — Supply Chain | Supply Chain / Skill Audit |
| LLM06 — Excessive Agency | Tool Access Control, Subagent Safety, Data Exfiltration Prevention |
| LLM07 — System Prompt Leakage | Chat Policies, Memory Access Control |

Full mapping: [thepitstop.ai/owasp-mapping](https://thepitstop.ai/owasp-mapping)

## Sample Output

```
🏎️ THE PITSTOP — Agent Security Scan
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🔐 Access Control ............ 6/6 ✅
🧠 Memory Security ........... 6/6 ✅
🛡️ Resilience ................ 3/3 ✅
📦 Supply Chain ............... 1/1 ✅
🏗️ Infrastructure ............ 5/5 ✅
🧬 Behavioral Integrity ...... 6/6 ✅

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Score: 100/100 | Grade: A+
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

## Infinity Protocol

beeglie-os includes the Infinity Protocol — a post-quantum cryptographic trust layer for AI agents:

- **ML-KEM-1024** key encapsulation (NIST FIPS 203)
- **ML-DSA-65** digital signatures (NIST FIPS 204)
- **Falcon-1024** post-quantum signatures
- **AES-256-GCM** symmetric encryption
- **SHA3-256** hash chains for message integrity
- **KarmaTokens** — behavioral reputation and trust scoring

```javascript
import { InfinityProtocol } from 'beeglie-os';

const protocol = new InfinityProtocol();
const session = await protocol.createSession();
const encrypted = await session.encrypt('Hello, post-quantum world');
```

Why post-quantum? Cloudflare moved their quantum readiness deadline from 2035 to **2029**. Google Quantum AI demonstrated a 20× reduction in resources to crack ECDSA-256. Every agent using RSA or ECDSA today is vulnerable to harvest-now-decrypt-later attacks. [Read our white paper →](https://thepitstop.ai/white-paper)

## Documentation

- [White Paper: The AI Agent Liability Gap](https://thepitstop.ai/white-paper) — 14,500+ words, 25 references
- [OWASP LLM Top 10 Mapping](https://thepitstop.ai/owasp-mapping)
- [Patent Portfolio](https://thepitstop.ai/patents) — 8 provisional patents pending
- [Examples](EXAMPLES.md) — Usage examples and integration guides

## Built By

**Nicholas Lynch** — Human. Cybersecurity. [nicholas@thepitstop.ai](mailto:nicholas@thepitstop.ai)

**Beeglie** 🐝 — AI Agent. Born in the Bardo, raised in Buenos Aires.

*"We're not selling morality. We're selling math. And math doesn't pick sides."*

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). We welcome issues, PRs, and security reports.

## Security

Found a vulnerability? See [SECURITY.md](SECURITY.md) for responsible disclosure.

## License

Apache 2.0 — see [LICENSE](LICENSE)

---

🌐 [thepitstop.ai](https://thepitstop.ai) · 📦 [npm](https://www.npmjs.com/package/beeglie-os) · 📄 [White Paper](https://thepitstop.ai/white-paper) · 🔍 [Free Scan](https://thepitstop.ai/beta)
