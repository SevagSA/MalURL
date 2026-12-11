from phishing_detection.data_collection.benign_collector import (
    parse_tranco_csv, sample_domains, seed_rows, select_internal_links)
from phishing_detection.data_collection.phishtank_collector import (
    dedupe, parse_openphish_feed, parse_phishtank_records)


def test_phishtank_keeps_only_verified_online():
    recs = [
        {"phish_id": "1", "url": "http://a.xyz/login", "verified": "yes", "online": "yes", "target": "PayPal",
         "submission_time": "2026-12-01T10:00:00+00:00", "verification_time": "2026-12-01T11:00:00+00:00"},
        {"phish_id": "2", "url": "http://b.xyz/", "verified": "no", "online": "yes"},
        {"phish_id": "3", "url": "http://c.xyz/", "verified": "yes", "online": "no"},
    ]
    rows = parse_phishtank_records(recs)
    assert [r["phish_id"] for r in rows] == ["1"]
    r = rows[0]
    assert r["label"] == 1 and r["source"] == "phishtank" and r["target"] == "PayPal" and r["collected_at"]


def test_openphish_feed_and_dedupe():
    rows = parse_openphish_feed("http://x.top/a\n\n# c\nhttp://x.top/a\nhttp://y.top/\n")
    assert len(dedupe(rows)) == 2 and rows[0]["verified"] == "unknown"


def test_tranco_parse_and_stratified_sample():
    text = "\n".join(f"{i},site{i}.com" for i in range(1, 30001))
    ranked = parse_tranco_csv(text)
    picked = sample_domains(ranked, 30, exclude_domains={"site5.com"})
    assert "site5.com" not in {d for _, d in picked}
    assert any(r <= 1000 for r, _ in picked) and any(r > 10000 for r, _ in picked)
    rows = seed_rows(picked[:2], "ABC")
    assert rows[0]["url"].startswith("https://") and rows[0]["label"] == 0 and rows[0]["tranco_list_id"] == "ABC"


def test_internal_links_prefer_login():
    html = """<a href="/about">About</a><a href="https://shop.site.com/cart">Cart</a>
              <a href="/account/login">Sign in</a><a href="https://other.com/">x</a><a href="#top">t</a>"""
    links = select_internal_links(html, "https://www.site.com/", max_links=3)
    urls = [u for u, _ in links]
    assert links[0] == ("https://www.site.com/account/login", "login")
    assert all("other.com" not in u for u in urls)
