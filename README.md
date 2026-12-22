# Phishing URL Detection System

A portfolio-ready machine-learning web application that classifies a submitted URL using **URL-string features only**.

> **Important scope note:** The UCI PhiUSIIL dataset includes features derived from both URLs and webpage source code. This project deliberately trains only on features that can be extracted from the URL string itself. It does not claim to inspect page HTML, browser behaviour, certificates, redirects, or live reputation feeds.

## Features

- URL-only feature extraction (length, dots, hyphens, digits, special characters, IP host, HTTPS scheme, suspicious tokens, subdomain count, entropy, and more).
- Train/test split with stratification.
- Compare Logistic Regression and Random Forest.
- Accuracy, precision, recall, F1, ROC-AUC (when available), confusion matrix, and classification report.
- Flask interface with URL validation and clear prediction output.
- Model and evaluation metadata saved locally.
- No URL is opened or fetched by the application.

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

## 3. Download the dataset

```bash
python download_dataset.py
```

This uses the `ucimlrepo` package to fetch UCI dataset ID **967** and saves the original data to `data/raw/phiusiil.csv`.

Dataset: [UCI PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967/phiusil+phishing+url+dataset)

The dataset contains 235,795 rows: 134,850 legitimate and 100,945 phishing examples. UCI documents labels as `1 = legitimate` and `0 = phishing`. Dataset licence: CC BY 4.0.

Citation:
Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)*. UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545.

## 4. Train models

```bash
python train_model.py
```

The training script:
1. Loads the CSV and locates the `URL` and `label` columns.
2. Keeps only raw URL text and labels; it does not use webpage/HTML-derived fields.
3. Extracts URL-string features.
4. Creates a stratified train/test split.
5. Compares Logistic Regression and Random Forest.
6. Saves the best model to `models/phishing_model.joblib`.
7. Saves metrics and a confusion matrix image in `reports/`.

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
├── train_model.py
├── download_dataset.py
├── feature_extractor.py
├── requirements.txt
├── data/
│   ├── raw/                 # downloaded dataset (not committed)
│   └── sample_urls.csv      # tiny illustrative examples, not training data
├── models/                  # generated after training (not committed)
├── reports/                 # generated after training
├── templates/
│   └── index.html
├── static/
│   ├── css/style.css
│   └── js/main.js
└── tests/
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
