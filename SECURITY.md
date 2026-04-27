# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in beeglie-os, please report it responsibly.

**DO NOT open a public GitHub issue for security vulnerabilities.**

### How to Report

Email: **security@thepitstop.ai**

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Response Timeline

| Action | Timeline |
|--------|----------|
| Acknowledgment | Within 48 hours |
| Initial assessment | Within 7 days |
| Fix development | Within 30 days |
| Public disclosure | 90 days after report (coordinated) |

### Scope

In scope:
- Security checks that miss real vulnerabilities
- Auto-fix commands that introduce new vulnerabilities
- Authentication or access control bypasses
- Information disclosure in scan reports
- Supply chain issues in the package itself

Out of scope:
- Vulnerabilities in scanned agents (not our code)
- Denial of service via resource exhaustion
- Issues requiring physical access

### Recognition

We maintain a security hall of fame for responsible disclosures. With your permission, we'll credit you in our CHANGELOG and on thepitstop.ai.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.3.x   | ✅ Current |
| 0.2.x   | ⚠️ Critical fixes only |
| < 0.2   | ❌ Unsupported |
