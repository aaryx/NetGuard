# Security Policy

## Supported Versions

NetGuard follows semantic versioning. Security updates and patches are actively provided for the current major release series:

| Version | Supported | Status |
| :--- | :--- | :--- |
| **2.0.x** | :white_check_mark: | Current active release branch |
| 1.0.x | :x: | End of Life (EOL) – upgrade to 2.0.x recommended |
| < 1.0 | :x: | Unsupported prototype |

---

## Reporting a Vulnerability

We take the security of NetGuard and the privacy of its users seriously. If you discover a security vulnerability or security bug, please disclose it responsibly.

### How to Report
- **Preferred Method**: Use GitHub's private reporting feature:
  [Report a Vulnerability via GitHub Advisories](https://github.com/aaryx/NetGuard/security/advisories/new)
- **Direct Maintainer Contact**: Email the project maintainer at `aaryansingh24082005@gmail.com` with the subject line `[SECURITY] NetGuard Vulnerability Report`.

### What to Include
To help us investigate and resolve the issue quickly, please provide:
1. A clear description of the vulnerability and its potential impact.
2. Step-by-step reproduction instructions or a minimal Proof-of-Concept (PoC) capture file.
3. The affected versions of NetGuard, Java runtime, and operating system.
4. Any proposed patches or mitigations, if available.

### Response Commitments
- **Acknowledgment**: Within 48 hours of receipt.
- **Triage & Assessment**: Within 5 business days, including confirmation of severity and impact.
- **Remediation**: Coordinated patch development, verification, and release announcement.

> [!CAUTION]
> **Please do not report security vulnerabilities via public GitHub issues, discussions, or social media.**

---

## Defensive Security Architecture

NetGuard processes untrusted raw network traffic and arbitrary PCAP files. To protect analysts running the tool, several defensive mechanisms are built in:

1. **Defensive Packet Parsing**:
   - Zero length and malformed packet guardrails prevent infinite loops and OutOfMemory errors.
   - Pcap4J packet dissection runs within strict buffer boundaries.
2. **Sanitized Export & Reporting**:
   - HTML and PDF reports escape extracted packet strings, HTTP headers, and DNS domain names to prevent injection attacks.
   - PCAP anonymization replaces internal IP/MAC addresses while preserving packet protocol integrity.
3. **Local Database Security**:
   - SQLite queries utilize parameterized prepared statements, preventing SQL injection.
   - Database files reside in the user's local profile (`%USERPROFILE%\.netguard\`) with standard OS file-level permissions.
4. **Passive Architecture**:
   - NetGuard operates in read-only listen mode or offline PCAP replay mode. It does not transmit raw packets, conduct port scans, or probe external hosts.

---

## Automated Vulnerability Auditing

- **Dependabot**: Monitors Maven dependencies and GitHub Actions workflows weekly for newly published CVEs.
- **Continuous Integration**: Every commit and pull request runs automated regression test suites across Linux and Windows environments before merging.
