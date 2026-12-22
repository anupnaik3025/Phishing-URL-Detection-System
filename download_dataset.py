"""Download UCI PhiUSIIL dataset (ID 967) into data/raw/."""
from pathlib import Path
import pandas as pd
from ucimlrepo import fetch_ucirepo

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "data" / "raw" / "phiusiil.csv"

def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    print("Fetching UCI PhiUSIIL dataset (ID 967)...")
    dataset = fetch_ucirepo(id=967)
    features = dataset.data.features.copy()
    targets = dataset.data.targets.copy()
    combined = pd.concat([features, targets], axis=1)
    combined.to_csv(OUT, index=False)
    print(f"Saved {len(combined):,} rows to: {OUT}")
    print("Expected label mapping: 1 = legitimate, 0 = phishing")

if __name__ == "__main__":
    main()
