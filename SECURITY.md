# Security policy

## Scope and supported versions
The default branch is the current development version. Older snapshots are not guaranteed security fixes. LinkShield is an experimental defensive analysis tool, not a substitute for professional threat intelligence or endpoint protection. A low score does not establish safety.

## Reporting vulnerabilities
Use GitHub's private vulnerability reporting feature if available: https://github.com/byteforge0/linkshield_v5/security/advisories/new . If it is unavailable, contact the maintainer privately using a contact method listed on the GitHub profile https://github.com/byteforge0 . Do not disclose exploit details in public issues. If no private channel is available, open a minimal issue asking for one without technical details.

Include the affected commit/version, environment, impact, safe reproduction steps, and proposed mitigation if known. Remove credentials, tokens, personal data and live malicious links. Please coordinate disclosure with the maintainer before publishing. Response times are best effort; there is no bug bounty or guaranteed SLA.

## Safe use
Do not open suspicious URLs to test the scanner. Use synthetic fixtures. Do not submit confidential URLs to public demos. The local analyzer is based on URL structure and optional local ML; it does not establish the real destination or website behavior. Never load untrusted joblib/pickle models, which may execute code. Do not use this tool to target systems without permission.
