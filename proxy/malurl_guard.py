"""mitmproxy addon - PLACEHOLDER.  Owner: Ipek.

Right now the proxy only passes traffic through.
TODO: for each request, send the URL to BACKEND_URL (env var) and block bad ones.
After editing: docker compose restart proxy
"""
from mitmproxy import http, ctx
from urllib.parse import parse_qs, urlencode
import json
import secrets

PASSWORD_FIELDS = {
    "password",
    "passwd",
    "pwd",
    "pass",
    "passcode",
}
def generate_canary():
    return "CANARY_" + secrets.token_urlsafe(12)

def replace_password_with_canary(flow: http.HTTPFlow):
    request = flow.request

    if request.method.upper() not in {"POST", "PUT", "PATCH"}:
        return False

    content_type = request.headers.get("content-type", "").lower()

    # HTML form
    if "application/x-www-form-urlencoded" in content_type:
        try:
            body = parse_qs(
                request.get_text(strict=False),
                keep_blank_values=True
            )

            for field in body.keys():
                if field.lower() in PASSWORD_FIELDS:
                    canary = generate_canary()
                    body[field] = [canary]

                    request.text = urlencode(
                        body,
                        doseq=True
                    )

                    ctx.log.info(
                        f"[MalURL] Credential detected: "
                        f"type=form field={field}"
                    )

                    ctx.log.info(
                        "[MalURL] Password replaced with unique canary"
                    )

                    return True

        except Exception as e:
            ctx.log.warn(f"Could not parse form body: {e}")

    # JSON
    if "application/json" in content_type:
        try:
            body = request.json()

            if isinstance(body, dict):
                for field in body.keys():
                    if str(field).lower() in PASSWORD_FIELDS:
                        canary = generate_canary()
                        body[field] = canary

                        request.text = json.dumps(body)

                        ctx.log.info(
                            f"[MalURL] Credential detected: "
                            f"type=json field={field}"
                        )

                        ctx.log.info(
                            "[MalURL] Password replaced with unique canary"
                        )

                        return True

        except Exception as e:
            ctx.log.warn(f"Could not parse JSON body: {e}")

    return False


def request(flow: http.HTTPFlow) -> None:
    ctx.log.info(f"Protocol: {flow.request.scheme}")
    ctx.log.info(f"Host: {flow.request.host}")
    ctx.log.info(f"URL: {flow.request.pretty_url}")
    ctx.log.info(f"Method: {flow.request.method}")
    ctx.log.info(
        f"Content-Type: "
        f"{flow.request.headers.get('content-type', '')}"
    )

    replace_password_with_canary(flow)