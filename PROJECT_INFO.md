# Project notes

- The application performs offline URL-string feature extraction, syntax/error diagnostics, homograph/typosquatting detection, and threat-intelligence lookups without making network calls to submitted URLs.
- Both `models/phishing_model.joblib` (pre-trained bundle) and `inbuilt_ai.py` + `data/inbuilt_corpus.json.gz` (automatic self-bootstrapping fallback) are bundled directly so `python app.py` runs with zero separate download or training setup.
- Optional retraining (`download_dataset.py` + `train_model.py`) integrates UCI PhiUSIIL (`1 = legitimate, 0 = phishing`, mapped to `1 = phishing, 0 = legitimate`), OpenPhish active phishing URLs, PhishingArmy phishing domains, and Tranco Top 1M domains.
- Because UCI PhiUSIIL legitimate entries are bare `https://www.<domain>` homepages, `train_model.py` augments only the legitimate training split with synthetic benign path/query/subdomain variants while evaluating on untouched held-out test splits.
- Large raw datasets and feeds in `data/raw/` remain excluded from Git; run `python download_dataset.py` only if you want to refresh raw training feeds locally.
- No performance figures are claimed beyond local evaluation on held-out test splits, and no static detector guarantees 100% real-world accuracy.
