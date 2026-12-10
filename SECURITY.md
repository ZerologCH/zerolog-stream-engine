# Security Policy — zerolog-stream-engine

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | Active development (pre-1.0) |

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via email to **security@zerolog.ch** (or via GitHub Private Vulnerability Reporting once published).

Do **not** open public issues for undisclosed vulnerabilities.

### What to Include
- Affected component, version/commit SHA, and reproduction steps
- Minimal proof-of-concept payload or trace (without real user data or credentials)
- Expected vs. actual security boundary behavior

### Response & Disclosure Timeline
- Initial acknowledgement: target within 72 hours
- Triage & severity classification (CVSS / impact): target within 7 days
- Coordinated fix & advisory release: target within 30 days for High/Critical issues

## Security Boundaries & Guarantees
- **No custom cryptography:** TLS and cryptographic primitives rely exclusively on vetted standard libraries.
- **Zero-Retention default:** No prompts, completions, tool arguments/outputs, terminal streams, or credentials are written to persistent logs, traces, metrics, or artifacts.
- **Pre-production notice:** Automated and multi-agent security reviews do not replace an independent external human security audit before deploying into high-risk production environments.
