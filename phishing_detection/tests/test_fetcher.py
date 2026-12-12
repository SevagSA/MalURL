import socket

import pytest

from phishing_detection.data_collection import website_fetcher as wf
from phishing_detection.data_collection.website_fetcher import (
    SafeFetcher, UnsafeURLError, is_public_ip, resolve_public, sanitize_set_cookie, validate_url)


@pytest.mark.parametrize("ip,expected", [
    ("8.8.8.8", True), ("1.1.1.1", True), ("2606:4700:4700::1111", True),
    ("127.0.0.1", False), ("10.0.0.5", False), ("172.16.3.4", False), ("192.168.1.1", False),
    ("169.254.169.254", False), ("100.64.0.1", False), ("0.0.0.0", False), ("224.0.0.1", False),
    ("::1", False), ("fe80::1", False), ("fc00::1", False), ("::ffff:127.0.0.1", False),
    ("::ffff:10.0.0.1", False), ("2002:7f00:0001::1", False), ("not-an-ip", False),
])
def test_is_public_ip(ip, expected):
    assert is_public_ip(ip) is expected


@pytest.mark.parametrize("url,reason", [
    ("ftp://example.com/", "bad_scheme"), ("file:///etc/passwd", "bad_scheme"),
    ("http://localhost/", "internal_name"), ("http://printer.local/", "internal_name"),
    ("http://intranet/", "single_label_host"), ("http://127.0.0.1/", "private_ip"),
    ("http://[::1]/", "private_ip"), ("https://example.com:6379/", "bad_port"), ("http:///x", "no_host"),
])
def test_validate_url_rejects(url, reason):
    with pytest.raises(UnsafeURLError) as e:
        validate_url(url)
    assert e.value.reason == reason


def test_validate_url_accepts_public():
    assert validate_url("https://Example.com/login?x=1") == ("https", "example.com", 443)


def _fake_getaddrinfo(answers):
    def fake(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in answers]
    return fake


def test_resolve_rejects_private_after_dns(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(["93.184.216.34", "10.0.0.1"]))
    with pytest.raises(UnsafeURLError) as e:
        resolve_public("rebind.example", 80)
    assert e.value.reason == "private_ip_after_dns"


def test_resolve_accepts_public(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(["93.184.216.34"]))
    assert resolve_public("example.com", 443) == "93.184.216.34"


class FakeResp:
    def __init__(self, status, headers=None, body=b""):
        self.status = status
        self.headers = headers or {}
        self._body = body

    def stream(self, n, decode_content=True):
        for i in range(0, len(self._body), n):
            yield self._body[i:i + n]

    def release_conn(self):
        pass

    def drain_conn(self):
        pass


class Headers(dict):
    def items(self):
        return list(super().items())


def test_redirect_to_internal_is_blocked(monkeypatch):
    """A public page redirecting to the cloud metadata IP must not be followed."""
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(["93.184.216.34"]))
    f = SafeFetcher()
    calls = []

    def fake_open(url, headers, deadline):
        wf.validate_url(url)          # the real check every hop goes through
        calls.append(url)
        return FakeResp(302, Headers({"Location": "http://169.254.169.254/latest/meta-data"})), "93.184.216.34"

    monkeypatch.setattr(f, "_open", fake_open)
    r = f.fetch("http://evil.example/")
    assert not r.ok and r.error == "private_ip"
    assert calls == ["http://evil.example/"]


def test_size_limit_truncates():
    f = SafeFetcher(max_bytes=1000)
    body, truncated = f._read_limited(FakeResp(200, body=b"a" * 5000), deadline=float("inf"))
    assert truncated and len(body) == 1000


def test_html_fetch_and_cookie_sanitising(monkeypatch):
    f = SafeFetcher()
    html = b"<html><head><title>x</title></head><body>hello</body></html>"
    hdrs = Headers({"Content-Type": "text/html; charset=utf-8", "Set-Cookie": "sid=SECRET123; Path=/; Secure; HttpOnly"})
    monkeypatch.setattr(f, "_open", lambda url, h, d: (FakeResp(200, hdrs, html), "93.184.216.34"))
    r = f.fetch("https://example.com/")
    assert r.ok and "hello" in r.html
    assert "SECRET123" not in str(r.response_headers)
    assert "cookie" not in {k.lower() for k in r.request_headers}


def test_non_html_rejected(monkeypatch):
    f = SafeFetcher()
    monkeypatch.setattr(f, "_open", lambda url, h, d: (FakeResp(200, Headers({"Content-Type": "application/zip"}), b"PK.."), "93.184.216.34"))
    r = f.fetch("https://example.com/a.zip")
    assert not r.ok and r.error == "non_html" and r.html is None


def test_sanitize_set_cookie():
    out = sanitize_set_cookie("token=abc.def; Domain=x.com; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert out.startswith("token=<redacted>") and "abc" not in out and "Secure" in out and "HttpOnly" in out
