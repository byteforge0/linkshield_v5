# Contributing to LinkShield

Contributions to defensive URL analysis, documentation, accessibility, and testing are welcome.

## Set up
Use Python 3.11 or 3.12. Fork the repository, clone your fork, and create a feature branch.
```bash
python -m venv .venv
# Activate: source .venv/bin/activate (Linux/macOS) or .venv\Scripts\Activate.ps1 (Windows)
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
python -m streamlit run app.py
```
Training the optional local model: `python train.py`. Never commit model binaries, secrets or private datasets.

## Make a change
- Open an issue for significant design changes. For bugs, provide expected and actual behavior and a minimal safe reproduction.
- Keep changes focused, readable and covered by tests. Use reserved example domains and synthetic URLs; do not publish live phishing links, credentials, personal information or tokens.
- Explain detection-rule changes, potential false positives and limitations. Do not claim a link is guaranteed safe.
- Run tests before opening a PR. Include a summary, verification steps and any compatibility/privacy impact.
- Respect third-party licenses; only contribute code and data you have rights to share. Contributions are licensed under the repository's MIT license.

Be respectful, constructive and inclusive. For security-sensitive reports use [SECURITY.md](SECURITY.md), not a public issue.
