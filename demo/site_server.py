"""Tiny demo web server for the MalURL Guard demo (service `demo-site` in docker-compose.yml).

Serves the HTML files in demo/site/ and answers every POST by echoing what it received,
so you can see whether the gateway forwarded the real password or a CANARY_... value.
Never put real credentials in these pages.
"""
import html
import http.server
import os
from urllib.parse import parse_qs

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "site")


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode(errors="replace")
        fields = parse_qs(body, keep_blank_values=True)
        rows = "".join(f"<tr><td>{html.escape(k)}</td><td><code>{html.escape(', '.join(v))}</code></td></tr>"
                       for k, v in fields.items())
        page = (f"<!doctype html><meta charset=utf-8><title>Received</title>"
                f"<h1>What the server received</h1><p>{html.escape(self.path)}</p>"
                f"<table border=1 cellpadding=6>{rows}</table>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8090"))
    print(f"demo site on :{port}, serving {ROOT}", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
