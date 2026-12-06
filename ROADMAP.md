# LinkShield roadmap

LinkShield aims to make transparent, defensive URL analysis accessible to learners and security practitioners. This is a proposed, community-driven roadmap, not a promise of releases or adoption. The current engine is a prototype; it does not certify that URLs are safe.

## Phase 1 — Reliable foundations
- [x] Publish source and local installation instructions.
- [x] Provide rule-based findings and optional locally trained ML scoring.
- [ ] Expand regression tests for URL parsing, malformed input, user reports, domain boundaries and scheme handling.
- [ ] Establish reproducible builds, CI across supported Python versions, and dependency review.
- [ ] Document model limitations, data provenance and third-party licenses.
- [ ] Release a tagged baseline after tests and review.

Acceptance: reproducible setup, passing CI and documented limitations.

## Phase 2 — Detection quality
- [ ] Build a documented, legally reusable, sanitized benchmark corpus with legitimate and malicious examples.
- [ ] Prevent training/test leakage by splitting by registered domain and time where possible.
- [ ] Report precision, recall, false-positive rate and calibration on held-out data; do not treat demo scores as probabilities.
- [ ] Improve handling of IDNs, Unicode, redirects represented in parameters, and malformed URLs.
- [ ] Add severity explanations and regression fixtures for every new rule.

Acceptance: published benchmark methodology and measured results, not unsupported accuracy claims.

## Phase 3 — Accessibility and community
- [x] Provide a public, clearly scoped, privacy-conscious interactive [browser demo](https://linkshield-v5-demo.vercel.app).
- [ ] Add a CLI and documented JSON output for integrations.
- [ ] Improve keyboard navigation, screen-reader support, and English/German documentation.
- [ ] Create contributor-friendly issues and review guidelines.
- [ ] Collect voluntary feedback without collecting raw submitted URLs.

Acceptance: demo and CLI documentation, accessible interface and clear contribution path.

## Phase 4 — Sustainable integrations
- [ ] Evaluate opt-in reputable threat-intelligence providers, respecting terms and privacy.
- [ ] If network fetching is added, design SSRF protection, isolation, rate limits and consent before enabling it.
- [ ] Add versioned rules, changelog, reproducible releases and dependency monitoring.
- [ ] Explore packaging for PyPI only after API stability, tests and license review.

## How to help
See [CONTRIBUTING.md](CONTRIBUTING.md). Please open a discussion or issue before large changes. Report vulnerabilities through [SECURITY.md](SECURITY.md).
