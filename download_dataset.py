"""Download UCI PhiUSIIL and public phishing/domain intelligence feeds into data/raw/."""
from pathlib import Path
import argparse
import io
import urllib.request
import zipfile
import pandas as pd
from ucimlrepo import fetch_ucirepo

ROOT = Path(__file__).resolve().parent
RAW_DIR = ROOT / "data" / "raw"
PHIUSIIL_OUT = RAW_DIR / "phiusiil.csv"
OPENPHISH_OUT = RAW_DIR / "openphish.txt"
PHISHING_ARMY_OUT = RAW_DIR / "phishing_army.txt"
TRANCO_OUT = RAW_DIR / "tranco_top1m.csv"

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHING_ARMY_URL = "https://phishing.army/download/phishing_army_blocklist.txt"
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"


def _fetch_bytes(url: str, timeout: int = 30) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "PhishGuard-ML/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def download_phiusiil(refresh: bool = False) -> None:
    if PHIUSIIL_OUT.exists() and not refresh:
        print(f"UCI PhiUSIIL already exists at {PHIUSIIL_OUT} (pass --refresh to re-download).")
        return
    print("Fetching UCI PhiUSIIL dataset (ID 967)...")
    dataset = fetch_ucirepo(id=967)
    features = dataset.data.features.copy()
    targets = dataset.data.targets.copy()
    combined = pd.concat([features, targets], axis=1)
    combined.to_csv(PHIUSIIL_OUT, index=False)
    print(f"Saved {len(combined):,} rows to: {PHIUSIIL_OUT}")


def download_openphish() -> None:
    try:
        raw = _fetch_bytes(OPENPHISH_URL, timeout=20).decode("utf-8", errors="ignore")
        urls = [line.strip() for line in raw.splitlines() if line.strip() and not line.startswith("#")]
        OPENPHISH_OUT.write_text("\n".join(urls) + "\n", encoding="utf-8")
        print(f"Saved {len(urls):,} active phishing URLs to: {OPENPHISH_OUT}")
    except Exception as exc:
        print(f"Warning: could not fetch OpenPhish feed ({exc}).")


def download_phishing_army() -> None:
    try:
        raw = _fetch_bytes(PHISHING_ARMY_URL, timeout=25).decode("utf-8", errors="ignore")
        domains = [line.strip().lower() for line in raw.splitlines() if line.strip() and not line.startswith("#")]
        PHISHING_ARMY_OUT.write_text("\n".join(domains) + "\n", encoding="utf-8")
        print(f"Saved {len(domains):,} phishing domains to: {PHISHING_ARMY_OUT}")
    except Exception as exc:
        print(f"Warning: could not fetch PhishingArmy blocklist ({exc}).")


def download_tranco(refresh: bool = False) -> None:
    if TRANCO_OUT.exists() and not refresh:
        print(f"Tranco Top 1M already exists at {TRANCO_OUT} (pass --refresh to re-download).")
        return
    try:
        print("Fetching Tranco Top 1M domains...")
        zdata = _fetch_bytes(TRANCO_URL, timeout=45)
        with zipfile.ZipFile(io.BytesIO(zdata)) as archive:
            csv_name = archive.namelist()[0]
            content = archive.read(csv_name)
        TRANCO_OUT.write_bytes(content)
        line_count = len(content.splitlines())
        print(f"Saved {line_count:,} ranked domains to: {TRANCO_OUT}")
    except Exception as exc:
        print(f"Warning: could not fetch Tranco Top 1M ({exc}).")


def main():
    parser = argparse.ArgumentParser(description="Download datasets and threat-intelligence feeds.")
    parser.add_argument("--refresh", action="store_true", help="Force re-downloading cached CSV datasets.")
    args = parser.parse_args()

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    download_phiusiil(refresh=args.refresh)
    download_openphish()
    download_phishing_army()
    download_tranco(refresh=args.refresh)
    print("Dataset download finished.")


if __name__ == "__main__":
    main()
