# 🛡️ LinkShield

![Python](https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B?style=for-the-badge&logo=streamlit)
![Machine Learning](https://img.shields.io/badge/Machine%20Learning-Enabled-purple?style=for-the-badge)
![Cybersecurity](https://img.shields.io/badge/Cybersecurity-URL%20Risk%20Scanner-00C2FF?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Active-success?style=for-the-badge)

[![CI](https://github.com/byteforge0/linkshield_v5/actions/workflows/ci.yml/badge.svg)](https://github.com/byteforge0/linkshield_v5/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Live browser demo](https://linkshield-v5-demo.vercel.app) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

The browser demo implements a subset of the static heuristics and performs analysis locally without opening URLs or transmitting them. The full Python application supports additional rules and optional local ML. Demo source: [demo/index.html](demo/index.html).

**LinkShield** is a modern cybersecurity tool built to analyze suspicious URLs before you click.

It detects phishing, scam, fraud, tracking abuse, affiliate-abuse patterns, suspicious redirects, risky TLDs, and unusual URL structures using strict risk rules, machine learning, and explainable security findings.

---

## ✨ Preview

LinkShield includes a professional dark cyber-style dashboard with:

- 🧠 Strict risk engine
- 🛡️ Trusted-domain confidence
- 🚨 Critical / High / Medium / Low risk levels
- 🔍 URL feature analysis
- 📊 Machine-learning probability scoring
- 📋 Explainable security findings
- 🌐 Scam, phishing, tracking, and fraud pattern detection


<p align="center">
  <img src="./assets/preview.png" alt="LinkShield Preview Screen" width="800">
</p>

---

## 🚀 Features

### 🔐 Security Detection

- 🧪 Phishing URL detection
- 💸 Scam and fraud link analysis
- 📡 Tracking and campaign-link detection
- 🔁 Suspicious redirect-token detection
- 🎯 Click-fragment analysis
- 🧬 Random subdomain detection
- 🌍 Suspicious TLD detection
- 🧨 Dangerous URL scheme detection
- 🗂️ Risky file extension detection
- 🕵️ Affiliate-abuse pattern detection
- 🧾 Repeated, empty, and suspicious URL parameters
- 🌐 IP address detection inside URL parameters
- 🧩 Mismatched `domain=` parameter detection

### 🧠 Intelligence Engine

- 🤖 Machine-learning classification
- 🧱 Strict risk override rules
- ✅ Trusted-domain confidence
- 📊 Static URL feature extraction
- 🔎 Explainable security report
- ⚡ Fast local scanning

---

## 🧠 How LinkShield Works

LinkShield combines several detection layers:

### 1. Static URL Analysis

The URL is broken down into features such as URL length, domain structure, subdomain depth, query parameters, random-looking tokens, suspicious words, risky TLDs, encoded values, tracking IDs, and dangerous schemes.

### 2. Strict Risk Override Rules

Some combinations are too suspicious to stay low-risk.

For example:

- tracking domain + random subdomain + campaign IDs
- affiliate parameters + mismatched destination domain + IP tracking
- suspicious TLD + hash-like tracking value
- dangerous schemes like `javascript:` or `data:`

When these appear together, LinkShield forces the risk level higher.

### 3. Trusted-Domain Confidence

Normal links from trusted domains can be marked clearly as safer when their structure looks clean.

Examples:

- `google.com`
- `github.com`
- `microsoft.com`
- `wikipedia.org`
- `vodafone.de`
- `telekom.de`

### 4. Machine Learning

A local ML model is trained on URL features and gives an additional suspicious-link probability.

---

## 📦 Installation

### 1. Clone the repository

```bash
git clone https://github.com/byteforge0/linkshield_v5.git
cd linkshield_v5
```

---

### 2. Create a virtual environment

#### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

#### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
```

---

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

---

## 🧪 Train the Model

Optionally train the local machine-learning model. Without it, the rule-based scanner still works:

```bash
python train.py
```

This creates a model file inside the `models/` folder.

---

## ▶️ Run the App

```bash
python -m streamlit run app.py
```

Then open:

```text
http://localhost:8501
```

---

## 🧪 Example URLs

### ✅ Normal-looking links

```text
https://www.google.com
https://github.com/login
https://www.wikipedia.org
https://www.vodafone.de
```

### 🚨 Suspicious links

```text
https://suspicious.example/?sub5=35617&source_id=20733&encoded_value=223GDT1
https://randomtrackingdomain.example/s/token#?act=cl&pid=123456&uid=10
http://paypal-login-security-update.example/confirm-account
```

---

## 📁 Project Structure

```text
LinkShield/
│
├── app.py
├── train.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── linkshield/
│   ├── __init__.py
│   ├── features.py
│   ├── model.py
│   └── risk.py
│
├── data/
│   └── sample_urls.csv
│
└── models/
    └── .gitkeep
```

---

## Testing

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

CI runs on Python 3.11 and 3.12. The analyzer uses a bundled public suffix snapshot and does not visit submitted URLs. The risk score is a heuristic, not a calibrated probability.

## 🛠️ Tech Stack

- 🐍 Python
- 🎈 Streamlit
- 🤖 scikit-learn
- 📊 pandas
- 🔢 NumPy
- 🌐 tldextract
- 💾 joblib

---

## 🎯 Use Cases

LinkShield can be used for:

- cybersecurity portfolio projects
- phishing-awareness demonstrations
- scam-link analysis
- defensive URL inspection
- ML security experiments
- SOC-style prototype dashboards
- GitHub cybersecurity showcase projects

---

## ⚠️ Disclaimer

LinkShield is a defensive cybersecurity project.

No URL scanner can guarantee 100% accuracy. A low-risk result does not mean a link is absolutely safe, and a high-risk result should still be manually verified.

For production use, LinkShield should be combined with trusted threat-intelligence sources such as Google Safe Browsing, Microsoft Defender, VirusTotal, PhishTank, URLScan.io, or internal SOC feeds.

---

## 🧑‍💻 Author

Built by **Yazen Alsaho** (byteforge0).

---

## License

MIT — see [LICENSE](LICENSE). Third-party dependencies and datasets may have separate terms.

## ⭐ Support

If you like this project, consider starring the repository on GitHub.

```text
Stay safe. Scan before you click.
```
