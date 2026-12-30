import bz2, csv, io, json, os, hashlib
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from datetime import datetime, timezone

BASE = Path(__file__).resolve().parents[1]
DATA = BASE / "data"
FEED = DATA / "phishing_urls.txt"
META = DATA / "phishtank_metadata.json"

def normalize(raw):
    try:
        p = urlsplit((raw or "").strip())
        scheme = p.scheme.lower()
        host = p.hostname
        if scheme not in ("http", "https") or not host:
            return ""
        host = host.encode("idna").decode("ascii").lower()
        port = p.port
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        netloc = host
        if port is not None and not (
            (scheme == "http" and port == 80) or
            (scheme == "https" and port == 443)
        ):
            netloc += ":" + str(port)
        return urlunsplit((scheme, netloc, p.path or "/", p.query, ""))
    except (ValueError, UnicodeError):
        return ""

def main():
    DATA.mkdir(parents=True, exist_ok=True)
    key = os.environ.get("PHISHTANK_APP_KEY", "").strip()
    if key:
        url = f"https://data.phishtank.com/data/{key}/online-valid.csv.bz2"
    else:
        url = "https://data.phishtank.com/data/online-valid.csv.bz2"

    request = urllib.request.Request(url, headers={
        "User-Agent": "SENTINEL-INFOTELCOM/0.2.0",
        "Accept": "application/octet-stream"
    })

    print("[INFO] Téléchargement du flux PhishTank...")
    with urllib.request.urlopen(request, timeout=90) as response:
        compressed = response.read()

    raw = bz2.decompress(compressed)
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))

    if not reader.fieldnames or "url" not in reader.fieldnames:
        raise RuntimeError("Format CSV PhishTank invalide.")

    urls = set()
    for row in reader:
        if row.get("verified", "").lower() != "yes":
            continue
        if row.get("online", "").lower() != "yes":
            continue
        normalized = normalize(row.get("url", ""))
        if normalized:
            urls.add(normalized)

    if not urls:
        raise RuntimeError("Flux vide : ancienne base conservée.")

    content = (
        "# SENTINEL - PhishTank verified online URLs\n"
        "# Source: https://phishtank.org/\n"
        + "\n".join(sorted(urls)) + "\n"
    ).encode("utf-8")

    temp = FEED.with_suffix(".txt.tmp")
    temp.write_bytes(content)
    os.replace(temp, FEED)

    metadata = {
        "source": "PhishTank",
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "entries": len(urls),
        "sha256": hashlib.sha256(content).hexdigest(),
        "analysis_submission": False
    }
    META.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print("[OK] Base PhishTank installée.")
    print("[OK] URL uniques :", len(urls))
    print("[OK] SHA256 :", metadata["sha256"])
    print("[OK] Feed :", FEED)
    print("[OK] Analyse locale conservée.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("[ERREUR]", str(exc))
        raise SystemExit(1)