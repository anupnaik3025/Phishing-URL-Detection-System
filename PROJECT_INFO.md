# Project notes

- The application uses URL-string features only.
- UCI PhiUSIIL labels: 1 = legitimate, 0 = phishing; training converts to 1 = phishing, 0 = legitimate.
- The CSV is intentionally not bundled because the source file is about 54 MB and has its own CC BY 4.0 terms. Run `python download_dataset.py` to obtain it from UCI.
- No performance figures are claimed until you run the training script locally.
