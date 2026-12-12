import math
from pathlib import Path

import pytest

from phishing_detection.feature_extraction.brand_analyzer import domain_belongs_to_brand
from phishing_detection.feature_extraction.feature_extractor import extract_features, feature_names
from phishing_detection.feature_extraction.javascript_analyzer import count_patterns_tokens, _tokens
from phishing_detection.feature_extraction.utils import registered_domain

FIX = Path(__file__).parent / "fixtures"
PHISH = (FIX / "phish_microsoft.html").read_text()
BENIGN = (FIX / "benign_login.html").read_text()
RESP = [("Content-Type", "text/html"), ("Server", "Apache/2.4.29"), ("X-Powered-By", "PHP/5.6.40"),
        ("Set-Cookie", "PHPSESSID=<redacted>; path=/")]


@pytest.fixture(scope="module")
def phish():
    return extract_features("http://secure-office365-verify.example-host.top/owa/login.php", PHISH,
                            {"User-Agent": "UA", "Referer": "https://mail.example.org/"}, RESP)


@pytest.fixture(scope="module")
def benign():
    return extract_features("https://exampleforge.com/login", BENIGN, {"User-Agent": "UA"},
                            [("Content-Type", "text/html; charset=utf-8"), ("Strict-Transport-Security", "max-age=1"),
                             ("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", "deny")])


def test_registered_domain_uses_public_suffix_list():
    assert registered_domain("login.microsoftonline.co.uk") == "microsoftonline.co.uk"
    assert registered_domain("https://a.b.example.com.au/x") == "example.com.au"
    assert registered_domain("user.github.io") == "user.github.io"   # private PSL section
    assert registered_domain("203.0.113.7") == "203.0.113.7"


def test_html_structure(phish, benign):
    f = phish.features
    assert f["html_n_forms"] == 1 and f["html_n_password_inputs"] == 1 and f["html_n_email_inputs"] == 1
    assert f["html_n_hidden_inputs"] == 1 and f["html_has_login_language"] == 1
    assert phish.details["title"] == "Sign in to your Microsoft account"
    assert benign.features["html_n_links"] > phish.features["html_n_links"]


def test_forms(phish, benign):
    assert phish.features["form_n_credential_unrelated"] == 1
    assert phish.features["form_n_password_post"] == 1 and phish.features["form_n_password_get"] == 0
    assert benign.features["form_n_credential_unrelated"] == 0
    assert benign.features["form_n_same_domain"] == 1


def test_related_and_idp_forms_are_not_unrelated():
    html = """<form action="https://example.co.uk/login" method=post><input type=password></form>
              <form action="https://login.microsoftonline.com/common/oauth2" method=post><input type=password></form>"""
    f = extract_features("https://www.example.com/", html).features
    assert f["form_n_external"] == 2 and f["form_n_unrelated"] == 0


def test_unusual_destinations():
    html = """<form action="mailto:x@y.com"><input type=password></form>
              <form action="http://198.51.100.1:8080/p" method=post><input type=password></form>"""
    f = extract_features("https://site.com/", html).features
    assert f["form_n_unusual"] == 2 and f["form_n_mailto"] == 1


def test_brand(phish, benign):
    assert phish.details["detected_brand"] == "microsoft"
    assert phish.features["brand_domain_mismatch"] == 1 and phish.features["brand_is_microsoft"] == 1
    assert phish.features["brand_in_url_not_domain"] == 1
    assert benign.features["brand_domain_mismatch"] == 0


def test_brand_no_naive_substring_and_legit_domain():
    f = extract_features("https://recipes.com/", "<title>Pineapple cake</title><p>pineapple applesauce</p>").features
    assert f["brand_detected"] == 0
    f = extract_features("https://www.paypal.com/signin", "<title>Log in to your PayPal account</title><form><input type=password></form>").features
    assert f["brand_detected"] == 1 and f["brand_domain_mismatch"] == 0
    assert domain_belongs_to_brand("amazon.co.jp", "amazon")
    assert not domain_belongs_to_brand("amazon-security-check.com", "amazon")
    assert not domain_belongs_to_brand("paypal.xyz", "paypal")


def test_javascript(phish, benign):
    f = phish.features
    assert f["js_count_atob"] == 1 and f["js_count_fetch"] == 1 and f["js_count_redirect"] >= 1
    assert f["js_count_password_access"] >= 1 and f["js_count_value_read"] >= 1
    assert f["js_count_anti_debug"] >= 1 and f["js_n_base64_strings"] == 1
    assert f["js_n_external_suspicious"] == 1     # script from an IP over http
    assert benign.features["js_count_eval"] == 0  # "eval(" inside a string is not a call
    assert benign.features["js_n_external_suspicious"] == 0


def test_tokenizer_ignores_comments_and_strings():
    c = count_patterns_tokens(_tokens('// eval(x)\nvar a="eval(1)"; eval(b); new Function("x");'))
    assert c["eval"] == 1 and c["function_ctor"] == 1


def test_resources(phish, benign):
    assert phish.features["res_n_external_form_destinations"] == 1
    assert phish.features["res_n_ip_hosts"] == 1
    assert "collect-data.top" in phish.details["external_domains"]
    assert benign.features["res_n_external_domains"] >= 2


def test_headers(phish, benign):
    f = phish.features
    assert f["hdr_x_powered_by_php"] == 1 and f["hdr_server_apache"] == 1 and f["hdr_n_set_cookie"] == 1
    assert f["req_referer_external"] == 1
    assert benign.features["hdr_n_security_headers"] == 3 and benign.features["hdr_has_hsts"] == 1


def test_url(phish):
    f = phish.features
    assert f["url_suspicious_tld"] == 1 and f["url_path_has_php"] == 1 and f["url_n_subdomains"] == 1
    assert f["url_is_https"] == 0 and math.isnan(f["url_model_score"])


def test_combinations(phish, benign):
    assert phish.features["combo_pwd_and_unrelated_action"] == 1
    assert phish.features["combo_pwd_and_brand_mismatch"] == 1
    assert phish.features["combo_pwd_and_exfil"] == 1
    assert sum(v for k, v in benign.features.items() if k.startswith("combo_")) == 0


def test_feature_vector_is_stable_and_numeric(phish):
    names = feature_names()
    assert list(phish.features) == names
    assert all(isinstance(v, (int, float)) for v in phish.features.values())


def test_robust_to_garbage():
    for html in (None, "", b"\x00\xff<<<", "<html><script>function(</script>", "<form action='http://[bad'>"):
        r = extract_features("not a url", html)
        assert len(r.features) == len(feature_names())


def test_headers_accept_multiple_formats():
    a = extract_features("https://x.com/", "<p>x</p>", None, {"Set-Cookie": ["a=1", "b=2; Secure"]}).features
    b = extract_features("https://x.com/", "<p>x</p>", None, [("set-cookie", "a=1"), ("Set-Cookie", "b=2; Secure")]).features
    assert a["hdr_n_set_cookie"] == b["hdr_n_set_cookie"] == 2
    assert a["hdr_set_cookie_secure_ratio"] == 0.5
