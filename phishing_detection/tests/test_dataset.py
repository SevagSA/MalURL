import copy

from phishing_detection.dataset.dataset_builder import (
    build_dataset, feature_columns, load_dataset, model_feature_columns, save_dataset)
from phishing_detection.dataset.dataset_validation import check_dataset, validate_observation
from phishing_detection.tests.synthetic import _fetch, make_observations

GOOD_HTML = "<html><head><title>Shop</title></head><body>" + "<p>Real content here.</p>" * 20 + "</body></html>"


def obs(url, label, html=GOOD_HTML, final_url=None, ok=True, error=""):
    f = _fetch(final_url or url, html, [("Content-Type", "text/html")])
    f.update(ok=ok, error=error)
    return {"url": url, "label": label, "source": "t", "collected_at": "", "fetch": f}


def test_validation_rules():
    assert validate_observation(obs("https://a.com/", 0)) == (True, "ok")
    assert validate_observation(obs("https://a.com/", 1, ok=False, error="dns_error"))[1] == "fetch:dns_error"
    parked = "<html><title>a.com</title><body>This domain is for sale! Buy this domain today." + "x" * 300 + "</body></html>"
    assert validate_observation(obs("http://a.xyz/", 1, parked))[1] == "parked"
    susp = "<html><body>This Account has been suspended. Contact your hosting provider." + "x" * 300 + "</body></html>"
    assert validate_observation(obs("http://a.xyz/", 1, susp))[1] == "suspended"
    assert validate_observation(obs("http://a.xyz/", 1, "<html></html>"))[1] == "too_small"
    # benign that redirects to another site / is in the phishing feed
    assert validate_observation(obs("https://a.com/", 0, final_url="https://b.net/"))[1] == "benign_cross_domain_redirect"
    assert validate_observation(obs("https://a.com/", 0), phishing_domains={"a.com"})[1] == "benign_domain_in_phishing_feed"
    # dead phish redirected to the real brand
    assert validate_observation(obs("http://pp-login.xyz/", 1, final_url="https://www.paypal.com/"))[1] == "phish_redirects_to_legit_site"


def test_build_dataset_dedupes_and_separates_metadata(tmp_path):
    observations = make_observations(40, seed=1)
    dup = copy.deepcopy(observations[0])
    dup["url"] = dup["fetch"]["final_url"] = dup["url"].replace("://", "://copy.")
    observations.append(dup)                       # same HTML on another URL
    df, report = build_dataset(observations, max_class_ratio=None)
    assert report["duplicates_removed"] >= 1
    assert len(df) == len(observations) - report["duplicates_removed"]
    feats = feature_columns(df)
    assert not any(c.startswith("meta_") for c in feats) and "label" not in feats
    assert "meta_url" in df.columns and "meta_domain" in df.columns
    assert all(c not in model_feature_columns(feats) for c in ("req_has_cookie", "url_model_score", "res_known_malicious_domains"))
    path = save_dataset(df, report, tmp_path / "ds.parquet")
    back = load_dataset(path)
    assert len(back) == len(df) and (tmp_path / "feature_columns.json").exists()
    checks = check_dataset(back)
    assert checks["errors"] == []


def test_balancing():
    observations = [o for o in make_observations(60, seed=2) if o["label"] == 1] + \
                   [o for o in make_observations(20, seed=3) if o["label"] == 0]
    df, report = build_dataset(observations, max_class_ratio=1.5)
    counts = df["label"].value_counts()
    assert counts.max() <= int(counts.min() * 1.5)


def test_mixed_type_meta_columns_save(tmp_path):
    observations = make_observations(30, seed=7)
    for i, o in enumerate(observations):
        o["phish_id"] = 12345 + i if o["label"] == 1 else ""
        o["tranco_rank"] = i if o["label"] == 0 else ""
    df, report = build_dataset(observations, max_class_ratio=None, workers=2)
    path = save_dataset(df, report, tmp_path / "ds.parquet")
    assert len(load_dataset(path)) == len(df)


def test_phish_redirecting_to_tranco_site_is_dropped():
    benign = obs("https://acl.lu/", 0)
    benign["source"] = "tranco"
    phish = obs("http://mycmcm-renewlu.com/", 1, final_url="https://www.acl.lu/")
    df, report = build_dataset([benign, phish], max_class_ratio=None)
    assert report["validation"].get("phish:phish_redirects_to_legit_site") == 1
