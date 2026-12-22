# Project notes

- The application uses URL-string features only (canonicalized for `www.`, scheme omission, and trailing `/` on root paths, plus host-level impersonation, suspicious TLD, and digit-mixing signals).
- UCI PhiUSIIL labels: 1 = legitimate, 0 = phishing; training converts to 1 = phishing, 0 = legitimate.
- Because UCI PhiUSIIL legitimate entries are bare `https://www.<domain>` homepages, `train_model.py` augments only the legitimate training split with synthetic benign path/query/subdomain variants while evaluating on the untouched held-out test split.
- The CSV is intentionally not bundled because the source file is about 54 MB and has its own CC BY 4.0 terms. Run `python download_dataset.py` to obtain it from UCI.
- No performance figures are claimed until you run the training script locally.
