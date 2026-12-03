# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **QuantumShield**, please report it responsibly by contacting the QuantumShield security team privately before public disclosure.

- **Do not** open a public GitHub issue for suspected cryptographic, memory-safety, or side-channel vulnerabilities.
- Include a clear description, affected crate/package version, reproduction steps, and potential impact.

## Cryptographic Compliance Notice

- Passing NIST Known Answer Tests (KATs) / ACVP vectors demonstrates specification conformance, **not** FIPS 140-3 cryptographic module certification.
- Experimental algorithms (`quantumshield-pqc-fn-dsa-experimental`, `quantumshield-pqc-hqc-experimental`) are disabled by default and must not be used in production systems.
