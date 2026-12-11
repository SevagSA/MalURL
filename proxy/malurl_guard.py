
"""MalURL Guard mitmproxy addon. Owner: Ipek.

Detects credentials in HTML forms and JSON requests.
Applies risk-based forwarding, blocking, or canary replacement.
After editing: docker compose restart proxy
"""
from corporate_check import is_corporate_password, is_corporate_domain
from canary_store import init_db, save_canary
from mitmproxy import http
from urllib.parse import parse_qs, urlencode
import os
import urllib.request
import json
import secrets
import logging

logger = logging.getLogger(__name__)
init_db()

BACKEND_URL = os.getenv(
    "BACKEND_URL",
    "http://backend:8000/analyze"
)


PASSWORD_FIELDS = {
    "password",
    "passwd",
    "pwd",
    "pass",
    "passcode",
}


USERNAME_FIELDS = {
    "username",
    "user",
    "email",
    "login",
}


def generate_canary():
    return "CANARY_" + secrets.token_urlsafe(12)


def get_risk_band(url):
    try:
        payload = json.dumps({
            "url": url,
            "wait_llm": True
        }).encode("utf-8")

        api_request = urllib.request.Request(
            BACKEND_URL,
            data=payload,
            headers={
                "Content-Type": "application/json"
            },
            method="POST"
        )

        with urllib.request.urlopen(
            api_request,
            timeout=10
        ) as response:
            result = json.loads(response.read())

        band = result.get("band", "unsure")

        logger.info(f"[MalURL] Risk band: {band}")

        return band

    except Exception as e:
        logger.warning(f"[MalURL] Risk analysis failed: {e}")
        return "unsure"


def get_proxy_action(band):
    if band == "safe":
        return "forward"

    if band == "phishing":
        return "canary"

    return "block"
def check_corporate_password(flow, password):
    if is_corporate_password(password):
        if not is_corporate_domain(flow.request.host):
            logger.warning(
                "[MalURL] Corporate password blocked on external domain"
            )

            flow.response = http.Response.make(
                403,
                b"Corporate password blocked by MalURL Guard"
            )

            return True

    return False

def replace_password_with_canary(flow: http.HTTPFlow):
    request = flow.request

    if request.method.upper() not in {"POST", "PUT", "PATCH"}:
        return False

    content_type = request.headers.get(
        "content-type", ""
    ).lower()

    # HTML form
    if "application/x-www-form-urlencoded" in content_type:
        try:
            body = parse_qs(
                request.get_text(strict=False),
                keep_blank_values=True,
            )

            for field in body.keys():
                if field.lower() in PASSWORD_FIELDS:
                    # Corporate password protection
                    for key, values in body.items():
                        if key.lower() in PASSWORD_FIELDS:
                            for password in values:
                                if check_corporate_password(flow, password):
                                    return True
                    band = get_risk_band(request.pretty_url)
                    action = get_proxy_action(band)

                    logger.info(
                        f"[MalURL] Proxy action: {action}"
                    )

                    if action == "forward":
                        return False

                    if action == "block":
                        flow.response = http.Response.make(
                            403,
                            b"Blocked by MalURL Guard"
                        )
                        return True

                    canary = generate_canary()

                    username = None

                    for key, value in body.items():
                        if key.lower() in USERNAME_FIELDS:
                            if value:
                                username = value[0]
                            break

                    save_canary(
                        canary=canary,
                        username=username,
                        url=request.pretty_url,
                        domain=request.host,
                    )

                    for password_field in body:
                        if password_field.lower() in PASSWORD_FIELDS:
                            body[password_field] = [canary]

                    request.text = urlencode(
                        body,
                        doseq=True,
                    )

                    logger.info(
                        f"[MalURL] Credential detected: "
                        f"type=form field={field}"
                    )

                    logger.info(
                        "[MalURL] Password replaced with unique canary"
                    )

                    logger.info(
                        "[MalURL] Unique canary generated and stored"
                    )

                    return True

        except Exception as e:
            logger.warning(
                f"[MalURL] Form processing failed: {type(e).__name__}: {getattr(e, 'name', None)}"
            )
            flow.response = http.Response.make(
                403,
                b"Blocked by MalURL Guard"
            )
            return True

    # JSON
    if "application/json" in content_type:
        try:
            body = request.json()

            if isinstance(body, dict):
                for field in body.keys():
                    if str(field).lower() in PASSWORD_FIELDS:
                       
                       # Corporate password protection
                        for key, value in body.items():
                            if str(key).lower() in PASSWORD_FIELDS:
                                if not isinstance(value, str):
                                    raise ValueError("Invalid Password Format")
                                if check_corporate_password(flow, value):
                                    return True
                        band = get_risk_band(request.pretty_url)
                        action = get_proxy_action(band)

                        logger.info(
                            f"[MalURL] Proxy action: {action}"
                        )

                        if action == "forward":
                            return False

                        if action == "block":
                            flow.response = http.Response.make(
                                403,
                                b"Blocked by MalURL Guard"
                            )
                            return True

                        canary = generate_canary()

                        username = None

                        for key, value in body.items():
                            if str(key).lower() in USERNAME_FIELDS:
                                username = str(value)
                                break

                        save_canary(
                            canary=canary,
                            username=username,
                            url=request.pretty_url,
                            domain=request.host,
                        )

                        for password_field in body:
                            if str(password_field).lower() in PASSWORD_FIELDS:
                                body[password_field] = canary

                        request.text = json.dumps(body)

                        logger.info(
                            f"[MalURL] Credential detected: "
                            f"type=json field={field}"
                        )

                        logger.info(
                            "[MalURL] Password replaced with unique canary"
                        )

                        logger.info(
                            "[MalURL] Unique canary generated and stored"
                        )

                        return True

        except Exception:
            logger.warning("[MalURL] JSON processing failed")
            flow.response = http.Response.make(
                403,
                b"Blocked by MalURL Guard"
            )
            return True

    return False


def request(flow: http.HTTPFlow) -> None:
    logger.info(f"Protocol: {flow.request.scheme}")
    logger.info(f"Host: {flow.request.host}")
    logger.info(f"Method: {flow.request.method}")

    logger.info(
        f"Content-Type: "
        f"{flow.request.headers.get('content-type', '')}"
    )

    replace_password_with_canary(flow)
