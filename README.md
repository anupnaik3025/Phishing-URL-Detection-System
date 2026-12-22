# Phishing URL Detection System

A machine-learning and link-diagnostics web application that inspects any submitted URL for **phishing patterns, fake/typosquatted domains, hacker payload signatures, and syntax errors** using offline URL analysis and local threat-intelligence datasets.

> **Important scope note:** The application never visits, resolves DNS for, or executes any user-submitted URL. It evaluates URL-string features, structural/syntax rules, homoglyph/typosquatting checks, and local snapshots of public threat feeds without fetching live webpage HTML.

## Features

- **Link Error & Syntax Diagnostics:** Detects malformed schemes (`htp://`, `javascript:`, `data:`), invalid/out-of-range ports, broken IPv4 syntax, invalid percent-encoding, missing TLDs, spaces/control characters, and invisible zero-width characters.
- **Fake & Spoofed Domain Checks:** Detects Punycode (`xn--`), Cyrillic/Greek homograph confusables, brand impersonation (`login.microsoft.com.verify-user.com`), and Damerau-Levenshtein typosquatting (`arnazon.com`, `paypa1.com`).
- **Hacker & Malware Payload Signals:** Flags raw IP hosts, `@` authority tricks, double-slash path redirects, nested redirect URLs in query strings, executable payload extensions (`.exe`, `.apk`, `.ps1`, etc.), and XSS/SQLi/traversal signatures.
- **Multi-Source ML + Threat Intelligence:** Trains and compares Logistic Regression, Random Forest, Extra Trees, and Hist Gradient Boosting across **UCI PhiUSIIL**, **OpenPhish**, **PhishingArmy**, and **Tranco Top 1M**, bundling compact local lookup sets alongside the ML model.
- **Diagnostic Flask UI & JSON API:** Displays verdict, risk score (`0–100`), model confidence, parsed link anatomy, and itemized link errors/risk findings.
- **Privacy Minded:** No URL is opened, fetched, or navigated to by the application.

## Technology

Python, Flask, Pandas, NumPy, Scikit-learn, Matplotlib, Joblib, HTML, CSS, JavaScript.

## 1. Requirements

- Python 3.10 or newer
- Internet access for the one-time dataset download
- Windows PowerShell, macOS Terminal, or Linux shell

## 2. Setup

```bash
python -m venv venv
```

Windows PowerShell:
```powershell
venv\Scripts\Activate.ps1
```

macOS/Linux:
```bash
source venv/bin/activate
```

Install dependencies:
```bash
pip install -r requirements.txt
```

## 3. Download datasets and threat intelligence

```bash
python download_dataset.py
```

This downloads public training and reputation datasets into `data/raw/`:
1. **UCI PhiUSIIL (ID 967)** (`data/raw/phiusiil.csv`): 235,795 rows (`1 = legitimate`, `0 = phishing`, CC BY 4.0).
2. **OpenPhish** (`data/raw/openphish.txt`): Active community phishing URLs.
3. **PhishingArmy** (`data/raw/phishing_army.txt`): Community-aggregated phishing domain blocklist.
4. **Tranco Top 1M** (`data/raw/tranco_top1m.csv`): Top 1,000,000 ranked internet domains.

Citation:
Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)*. UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545.

## 4. Train models

```bash
python train_model.py
```

The training script:
1. Loads UCI PhiUSIIL, OpenPhish, PhishingArmy, and Tranco domains.
2. Creates stratified train/test splits and augments only the legitimate training split with realistic path, query, and subdomain variants to avoid bare-homepage dataset bias.
3. Extracts URL-string features via `feature_extractor.py`.
4. Compares Logistic Regression, Random Forest, Extra Trees, and Hist Gradient Boosting.
5. Saves the best model and compact threat/trusted domain lookup sets to `models/phishing_model.joblib`.
6. Saves evaluation metrics and a confusion matrix image in `reports/`.

Training may take a few minutes depending on your computer.

## 5. Run the web app

```bash
python app.py
```

Open http://127.0.0.1:5000 in your browser.

## 6. Project structure

```text
phishing-url-detection/
├── app.py
├── url_analyzer.py
├── train_model.py
├── download_dataset.py
├── feature_extractor.py
├── requirements.txt
├── data/
│   ├── raw/                 # downloaded datasets & feeds (not committed)
│   └── sample_urls.csv      # tiny illustrative examples, not training data
├── models/                  # generated after training (not committed)
├── reports/                 # generated after training
├── templates/
│   └── index.html
├── static/
│   ├── css/style.css
│   └── js/main.js
└── tests/
    ├── test_analyzer.py
    └── test_features.py
```

## Safety and limitations

- This is an educational classifier, not a security product or guarantee.
- A prediction can be wrong. Do not enter credentials or rely on this tool as the only protection.
- The dataset is a historical snapshot; phishing techniques and domains change.
- The app never visits the submitted URL. It only analyses the text.
- URL-only features cannot detect many attacks that require page content or reputation data.
- Do not use the output as the sole basis for blocking or allowing a website.

## Suggested GitHub description

"An educational phishing URL classifier using URL-string feature engineering, Scikit-learn model comparison, and a Flask web interface."

## Future improvements

- Evaluate on a separate, newer phishing dataset.
- Add threshold tuning and calibration.
- Add explainability for individual feature contributions.
- Add safe, sandboxed page analysis as a separately designed feature (not included here).
