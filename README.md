# PhishGuard — Smart Phishing & Link Safety Detection System

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-ML%20Ensemble-F7931E?logo=scikitlearn&logoColor=white)
![Analysis](https://img.shields.io/badge/Privacy-100%25%20Offline%20Inspection-00c875)

**PhishGuard** is a machine-learning and link-diagnostics web application that checks any submitted link for **phishing scams, fake lookalike domains, hacker payloads, and URL syntax errors** — completely offline, without ever visiting or opening the submitted website.

Built with a dark Matrix-inspired interface and **plain-English explanations**, PhishGuard translates technical security signals into clear verdicts, a `0–100` risk score, itemized error warnings, and a full link breakdown anyone can understand.

---

## Live Working Preview

### Safe Link Inspection (`Looks Safe`)
![PhishGuard Safe URL Inspection](docs/preview-safe.png)

### Phishing & Fake Lookalike Detection (`Unsafe — Likely Scam or Phishing Link`)
![PhishGuard Phishing Detection and Diagnostics](docs/preview-phishing.png)

---

## Key Capabilities

### 1. Link Error & Broken-URL Diagnostics
- **Bad prefixes & dangerous schemes:** Flags typos like `htp://` as well as executable/data schemes (`javascript:`, `data:`, `vbscript:`, `file:`).
- **Syntax & formatting faults:** Detects invalid or out-of-range ports (`:99999`), broken IPv4 addresses (`999.999.1.1`), missing top-level domains, extra dots (`..`), spaces/control characters, invisible zero-width Unicode characters, and cut-off percent-encoding.

### 2. Fake Brand, Lookalike & Hacker-Link Detection
- **Typosquatting & visual lookalikes:** Uses Damerau-Levenshtein edit distance and visual substitution folding (`rn` → `m`, `vv` → `w`, `0` → `o`, `1` → `l`) to catch domains like `arnazon.com`, `paypai.com`, `gogle.com`, and `paypa1-secure-login.com`.
- **Homograph & Punycode spoofing:** Detects `xn--` Punycode domains and Cyrillic/Greek lookalike characters (for example, `аpple.com` with a Cyrillic `а`).
- **Hacker & malware indicators:** Flags raw IP hosts, `@` authority redirect tricks, `//` path redirects, nested redirect URLs in query strings, executable payload extensions (`.exe`, `.apk`, `.ps1`, `.bat`, etc.), and XSS/SQLi/traversal signatures (`<script>`, `union select`, `../`, `%00`).

### 3. Hybrid Multi-Source Machine Learning + Offline Threat Intelligence
- Combines **43 deterministic URL-string features** (`feature_extractor.py`) via **Hist Gradient Boosting** with a **3–5 Character N-Gram TF-IDF + Logistic (`SGDClassifier`)** text model (`train_model.py`, late-fusion ensemble) trained across four real-world datasets:
  - **UCI PhiUSIIL** (`235,795` raw rows / `235,370` cleaned unique URLs)
  - **OpenPhish** (`300` active community phishing URLs)
  - **PhishingArmy** (`149,057` community phishing domains)
  - **Tranco Top 1M** (`1,000,000` ranked legitimate domains, top `49,988` indexed locally)
- Eliminates bare-homepage dataset bias by augmenting only the legitimate training split with realistic path, query, and subdomain variants while evaluating strictly on untouched held-out test splits.

### 4. Optional SSRF-Safe Deep Live Check (DNS, SSL & Redirects)
- **Offline by default:** URL inspection never touches the target domain unless you explicitly check **"Deep Live Check"** in the UI (or pass `"live_check": true` to `/api/predict`).
- **Live verification (`live_inspector.py`):** Resolves DNS (blocking private, loopback, link-local, and reserved IPs against SSRF), inspects TLS/SSL certificate validity (including newly issued `<= 14`-day certificates often used in throwaway campaigns), and safely follows up to 3 `HEAD` redirects to re-scan final landing URLs.

### 5. Accessible Cyber UI & JSON API
- **Plain-English diagnostics:** Clear risk rings (`0–100`), human-readable verdicts (`Looks Safe`, `Suspicious`, `Unsafe — Likely Scam or Phishing Link`, `Broken or Invalid Link`), `WHAT WE FOUND`, and `LINK PARTS EXPLAINED`.
- **Interactive controls:** One-click sample test buttons, optional `Deep Live Check` toggle, `Clear` button, `Copy Report`, `Effects: On/Off` toggle for the animated Matrix canvas, and Dark/Light mode toggle.
- **REST API:** Clean `/api/predict` and `/health` JSON endpoints.

---

## How Detection Works

```text
Submitted URL
   │
   ├─► 1. Syntax & Protocol Validator     ──► Bad ports, broken IPs, spaces, dangerous schemes
   ├─► 2. Homograph & Typosquatting Check  ──► Punycode, Cyrillic/Greek spoofs, 1-edit brand lookalikes
   ├─► 3. Threat-Intel & Hacker Scanner    ──► 149K+ phishing domains, .exe/.ps1 payloads, XSS/SQLi, '@' tricks
   ├─► 4. Hybrid AI Ensemble               ──► 43-Feature Hist Gradient Boosting + 3–5 Char-NGram TF-IDF
   └─► 5. Optional Live Check (Opt-In)     ──► SSRF-safe DNS lookup, SSL cert age check & HEAD redirects
                                                    │
                                                    ▼
                     Unified Risk Score (0–100), Verdict, Plain-English Findings & Link Breakdown
```

---

## Model Evaluation (Held-Out Test Splits)

All models are trained and evaluated in `train_model.py` on **65,134** untouched held-out test URLs (`47,074` from UCI PhiUSIIL + `18,060` from OpenPhish, PhishingArmy, and Tranco):

| Model | Multi-Source Accuracy | Precision | Recall | F1 Score | ROC-AUC |
| --- | :---: | :---: | :---: | :---: | :---: |
| **Hybrid (Hist Gradient Boosting + Char-NGram)** *(Selected)* | **98.07%** | **99.65%** | **95.87%** | **0.9773** | **0.9959** |
| Hist Gradient Boosting | 97.95% | 99.64% | 95.61% | 0.9758 | 0.9925 |
| Random Forest | 97.06% | 99.82% | 93.37% | 0.9649 | 0.9916 |
| Extra Trees | 96.14% | 99.91% | 91.15% | 0.9533 | 0.9901 |
| Logistic Regression | 95.64% | 98.88% | 90.94% | 0.9474 | 0.9768 |

On the **47,074-row UCI PhiUSIIL** test split alone, **Hybrid (Hist Gradient Boosting + Char-NGram)** achieves **98.15% accuracy**, **99.81% precision**, **95.84% recall**, **0.9778 F1**, and **0.9967 ROC-AUC**. Full metrics are saved in [`reports/metrics.json`](reports/metrics.json).

![Confusion Matrix](reports/confusion_matrix.png)

---

## Quick Start

### 1. Requirements
- Python **3.10** or newer
- No separate dataset download or training step is required to run the app — the pre-trained model (`models/phishing_model.joblib`) and a self-bootstrapping inbuilt AI engine (`inbuilt_ai.py`) are included directly in the repository.

### 2. Clone, Install & Run Immediately

```bash
git clone https://github.com/anupnaik3025/Phishing-URL-Detection-System.git
cd Phishing-URL-Detection-System
python -m venv venv
```

Activate the virtual environment:

- **Windows PowerShell:**
  ```powershell
  venv\Scripts\Activate.ps1
  ```
- **macOS / Linux:**
  ```bash
  source venv/bin/activate
  ```

Install packages and start the app:

```bash
pip install -r requirements.txt
python app.py
```

Open **`http://127.0.0.1:5000`** in your browser. If port `5000` is already in use on your machine, start on another port:

```bash
python -m flask --app app run --port 5001 --debug
```

### 3. (Optional) Refresh Live Threat Feeds & Retrain From Scratch

```bash
python download_dataset.py
python train_model.py
```

`download_dataset.py` fetches fresh UCI PhiUSIIL (ID `967`), OpenPhish, PhishingArmy, and Tranco Top 1M data into `data/raw/` (gitignored). `train_model.py` evaluates base classifiers plus the Hybrid Char-NGram ensemble, updates `models/phishing_model.joblib`, and regenerates `reports/`. If `models/phishing_model.joblib` is ever removed or loaded under an incompatible Python/`scikit-learn` version, `inbuilt_ai.py` automatically builds a working AI classifier from `data/inbuilt_corpus.json.gz` at startup.

---

## API Reference

### `POST /api/predict`
Analyzes a URL offline by default (or performs SSRF-safe live DNS, TLS/SSL certificate, and `HEAD` redirect checks when `"live_check": true` is passed) and returns the risk verdict, score, findings, and parsed anatomy.

**Request:**
```json
{
  "url": "https://arnazon.com/login",
  "live_check": false
}
```

**Response (`200 OK`):**
```json
{
  "url": "https://arnazon.com/login",
  "label": "Unsafe — Likely Scam or Phishing Link",
  "risk_level": "danger",
  "risk_score": 100,
  "is_phishing": true,
  "is_valid": true,
  "confidence": 100.0,
  "findings": [
    {
      "severity": "high",
      "category": "Fake Brand Lookalike",
      "message": "The name 'arnazon' looks almost identical to the real brand 'amazon' (by swapping lookalike letters such as 'rn' for 'm' or '1' for 'l')."
    }
  ],
  "parsed": {
    "scheme": "HTTPS (Encrypted)",
    "host": "arnazon.com",
    "registrable_domain": "arnazon.com",
    "subdomains": "None (Main site)",
    "path": "/login",
    "query": "None"
  }
}
```

### `GET /health`
Returns server readiness and indexed intelligence counts:
```json
{
  "status": "ok",
  "model_ready": true,
  "threat_domains": 149071,
  "trusted_domains": 49988
}
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

Covers URL feature extraction (`tests/test_features.py`) and syntax-error, typosquatting, homograph, payload, and threat-intel diagnostics (`tests/test_analyzer.py`).

---

## Project Structure

```text
Phishing-URL-Detection-System/
├── app.py                   # Flask web server, auto inbuilt-AI loader & JSON API
├── inbuilt_ai.py            # Self-contained fallback AI engine (zero external setup)
├── url_analyzer.py          # Syntax checks, typosquat/homograph radar, threat intel & scoring
├── live_inspector.py        # Optional SSRF-safe DNS, SSL/TLS cert & HEAD redirect checker
├── feature_extractor.py     # 43 deterministic URL-string features
├── download_dataset.py      # Optional: refreshes UCI PhiUSIIL, OpenPhish, PhishingArmy & Tranco
├── train_model.py           # Optional: retrains models & updates bundled intelligence
├── requirements.txt         # Python dependencies
├── PROJECT_INFO.md          # Engineering & dataset notes
├── data/
│   ├── raw/                 # Optional large raw downloads (gitignored)
│   ├── inbuilt_corpus.json.gz # Compact 4,000-URL fallback training corpus
│   └── sample_urls.csv      # Illustrative example URLs
├── docs/
│   ├── preview-safe.png     # Live UI screenshot: safe link inspection
│   └── preview-phishing.png # Live UI screenshot: fake lookalike detection & errors
├── models/
│   └── phishing_model.joblib # Bundled pre-trained model + threat/trusted domain index
├── reports/
│   ├── confusion_matrix.png # Held-out multi-source confusion matrix
│   └── metrics.json         # Evaluation metrics & feature list
├── static/
│   ├── css/style.css        # Cyber-dark & light responsive UI theme
│   └── js/main.js           # Matrix background, quick samples, theme & copy controls
├── templates/
│   └── index.html           # Plain-language security scanner interface
└── tests/
    ├── test_analyzer.py     # Link diagnostics, inbuilt AI & threat-intel tests
    └── test_features.py     # Feature extractor unit tests
```

---

## Safety, Privacy & Limitations

- **Never opens submitted links:** All inspection happens purely on the link string and local offline datasets — zero HTTP fetches or live DNS lookups are made to user-submitted URLs.
- **Educational tool, not an absolute guarantee:** No static URL analyzer can catch every brand-new zero-day attack or inspect live webpage HTML/certificates. Always verify sensitive websites independently before entering passwords, OTPs, or payment details.

## Dataset Citation

- Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)*. UCI Machine Learning Repository (Dataset ID 967, CC BY 4.0). https://doi.org/10.1016/j.cose.2023.103545
- Community feeds & rankings: [OpenPhish](https://openphish.com/), [PhishingArmy](https://phishing.army/), and [Tranco Top 1M](https://tranco-list.eu/).
