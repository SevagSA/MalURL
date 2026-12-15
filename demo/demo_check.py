"""Send a list of URLs through the MalURL Guard proxy and print what the gateway decided.

    python demo/demo_check.py                       # uses demo/urls.txt, proxy 127.0.0.1:8080
    python demo/demo_check.py --fetch-openphish 10  # first append 10 fresh phishing URLs from OpenPhish
    python demo/demo_check.py --proxy http://127.0.0.1:8080 --file my_urls.txt

Reads the X-MalURL-* headers the proxy adds (or detects the block page) and prints one row per URL,
plus a short summary. Only the standard library is needed (run it on the host, not in Docker).
TLS through the proxy is verified against certs/mitmproxy-ca-cert.pem when that file exists.
"""
from __future__ import annotations

import argparse
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OPENPHISH_FEED = "https://openphish.com/feed.txt"


def load(path: Path) -> list[tuple[str, str]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "," in line:
            label, url = line.split(",", 1)
            rows.append((label.strip(), url.strip()))
    return rows


def fetch_openphish(n: int, path: Path) -> None:
    with urllib.request.urlopen(OPENPHISH_FEED, timeout=20) as r:
        urls = [u.strip() for u in r.read().decode().splitlines() if u.strip()][:n]
    with path.open("a", encoding="utf-8") as f:
        f.write(f"# OpenPhish {time.strftime('%Y-%m-%d %H:%M')}\n")
        f.writelines(f"phishing,{u}\n" for u in urls)
    print(f"added {len(urls)} phishing URLs from OpenPhish to {path}")


def check(url: str, opener) -> dict:
    t0 = time.perf_counter()
    try:
        resp = opener.open(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 MalURL-demo"}), timeout=20)
        status, headers, body = resp.status, resp.headers, resp.read(4096)
    except urllib.error.HTTPError as e:
        status, headers, body = e.code, e.headers, e.read(4096)
    except Exception as e:
        return {"status": "ERR", "verdict": "error", "band": "-", "prob": "-", "stage": "-", "note": str(e)[:60]}
    blocked = b"Blocked by MalURL Guard" in body
    return {"status": status,
            "verdict": "BLOCK" if blocked else headers.get("X-MalURL-Verdict", "allow?"),
            "band": headers.get("X-MalURL-Band", "-"), "prob": headers.get("X-MalURL-Prob", "-"),
            "stage": headers.get("X-MalURL-Stage", "-"), "note": f"{(time.perf_counter() - t0) * 1000:.0f} ms"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://127.0.0.1:8080")
    ap.add_argument("--file", type=Path, default=ROOT / "demo" / "urls.txt")
    ap.add_argument("--fetch-openphish", type=int, default=0, metavar="N")
    a = ap.parse_args()
    if a.fetch_openphish:
        fetch_openphish(a.fetch_openphish, a.file)

    ca = ROOT / "certs" / "mitmproxy-ca-cert.pem"
    ctx = ssl.create_default_context(cafile=str(ca)) if ca.exists() else ssl._create_unverified_context()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": a.proxy, "https": a.proxy}),
                                         urllib.request.HTTPSHandler(context=ctx))
    stats = {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "err": 0}
    print(f"{'label':9} {'verdict':7} {'band':9} {'prob':5} {'stage':5} {'status':6} url")
    for label, url in load(a.file):
        r = check(url, opener)
        print(f"{label:9} {r['verdict']:7} {r['band']:9} {r['prob']:5} {r['stage']:5} {str(r['status']):6} {url}  ({r['note']})")
        if r["verdict"] == "error":
            stats["err"] += 1
        elif label == "phishing":
            stats["tp" if r["verdict"] == "BLOCK" else "fn"] += 1
        else:
            stats["fp" if r["verdict"] == "BLOCK" else "tn"] += 1
    print(f"\nphishing blocked {stats['tp']}/{stats['tp'] + stats['fn']}, "
          f"benign blocked {stats['fp']}/{stats['fp'] + stats['tn']}, errors {stats['err']}")


if __name__ == "__main__":
    main()
