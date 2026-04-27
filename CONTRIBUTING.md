# Contributing to beeglie-os

Thanks for your interest in contributing! 🐝

## Getting Started

```bash
git clone https://github.com/thepitstop-ai/beeglie-os.git
cd beeglie-os
npm test
```

All 86 tests should pass before submitting changes.

## How to Contribute

### Reporting Bugs
- Use the [Bug Report](https://github.com/thepitstop-ai/beeglie-os/issues/new?template=bug_report.md) template
- Include your Node.js version, OS, and beeglie-os version
- Include the full error output

### Requesting Features
- Use the [Feature Request](https://github.com/thepitstop-ai/beeglie-os/issues/new?template=feature_request.md) template
- Explain the security use case

### Submitting PRs
1. Fork the repo
2. Create a feature branch (`git checkout -b feature/my-check`)
3. Write tests for new checks
4. Ensure all tests pass (`npm test`)
5. Submit a PR with a clear description

## Code Style
- ESM modules (`import`/`export`)
- No external dependencies (zero-dep is a feature)
- Every security check needs a corresponding test
- Clear, descriptive variable names

## Adding a New Security Check
1. Add the check function in `modules/hardening/index.js`
2. Add a corresponding test in `tests/`
3. Update the README check count
4. Document the severity level and OWASP mapping if applicable

## Security Vulnerabilities
If you find a security vulnerability, please see [SECURITY.md](SECURITY.md) — do NOT open a public issue.

## Code of Conduct
See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Be excellent to each other.

## License
By contributing, you agree that your contributions will be licensed under Apache 2.0.
