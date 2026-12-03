# Security Policy

## Supported Versions

Security fixes are provided for the latest minor/patch release on the `main` branch targeting supported Checkmk 2.4+ / 2.5+ versions.

## Reporting a Vulnerability

Because Checkmk agent plugins often run with elevated privileges (`root`) on monitored hosts and special agents handle API credentials, please **do not** report security vulnerabilities in public GitHub issues or pull requests.

Instead, report vulnerabilities privately using **GitHub Security Advisories** (**Security → Advisories → Report a vulnerability** in this repository), or contact the maintainer listed in `manifest.json`.

Please include:
- Affected MKP version and Checkmk version
- Component involved (agent plugin, special agent, check plugin, or ruleset)
- Steps to reproduce or a minimal proof of concept (with any private hostnames/tokens redacted)
- Potential impact and any suggested remediation

We aim to acknowledge reports within 72 hours and coordinate a fix and release before public disclosure.
