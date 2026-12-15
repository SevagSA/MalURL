# End-to-end demo: URL model + HTML/JS model + canary

Branch `claude/project-thread-ytjlu0` (= `skeleton` + the HTML/JS model of PR 4 + this integration).
Nothing here changes the other branches.

```
Firefox ──► proxy (mitmproxy, proxy/malurl_guard.py) ──► website
              │ 1. request : URL ────────────────► backend /analyze ─► URL model (ml/, Sergei)
              │ 2. response: URL + HTML + headers ► backend /analyze ─► URL model + HTML/JS XGBoost
              │                                                          (phishing_detection/, Carlos)
              │                                      fused score ─► band safe / unsure / phishing
              │                                      unsure + ANTHROPIC_API_KEY ─► LLM second opinion (Marcus)
              └ 3. login POST to an "unsure" host: password ─► CANARY_xxxx (Ipek)
```

## How the decision is made

| Stage | When | Blocks if |
|---|---|---|
| URL | every page request, before contacting the server | URL score ≥ 0.7 (`URL_BLOCK_BAND=phishing`; `unsure` = ≥ 0.3) |
| HTML/JS | every HTML document that came back (status 200, ≤ 2 MB) | fused band is `phishing` |
| Canary | form/JSON POST with a password field | never blocks: replaces the password when the page with the form (Referer) is not `safe` |

Fused score = `0.6 × HTML score + 0.4 × URL score` (`HTML_WEIGHT`). Band: `< 0.3` safe, `0.3–0.7` unsure,
`≥ 0.7` phishing. A page is also `phishing` when the HTML score alone is ≥ 0.9 (`HTML_OVERRIDE`).

**Allow-list** (`backend/allowlist.txt`): hosts of these domains (subdomains included) are `safe` without
running the models, like a company gateway does for its own and well-known services. Without it, the first
test on a real PC blocked 5 of 10 legitimate sites (GitHub, Google Accounts, Microsoft and PayPal login pages by
the URL model; Wikipedia by the HTML model). Say this honestly in the presentation: the allow-list hides the
models' false positives on big brands, it does not fix them.
Static files (images, CSS, JS, fonts) skip the backend to keep pages fast.

Every decision is appended to `captures/verdicts.jsonl` (stage, URL score, HTML score, fused score,
indicators), and every response carries `X-MalURL-Verdict`, `X-MalURL-Band`, `X-MalURL-Prob`, `X-MalURL-Stage`.

## 1. Start the stack

Needs Docker Desktop and the URL model in `ml/models/model.joblib` (train it with `python -m ml.train`, see the
main README, or copy the one you already have). The HTML model is committed: nothing to train.

```powershell
git fetch origin
git checkout claude/project-thread-ytjlu0
Copy-Item .env.example .env              # optional: ports, ANTHROPIC_API_KEY, SSL_INSECURE
docker compose up -d --build
curl.exe http://localhost:8000/health    # must show "html_model": true
```

`docker compose logs -f proxy backend` shows the decisions live. The proxy caches URL verdicts for 1 hour: after
changing the backend, the allow-list or any threshold, run `docker compose restart proxy backend`.

**Antivirus that inspects HTTPS (Avast, Kaspersky, ...)**: if HTTPS sites fail with certificate errors in the
proxy log, set `SSL_INSECURE=true` in `.env` and run `docker compose up -d` again (lab only). Avast's Web Shield
also blocks known phishing pages before our gateway sees them: pause it for the live phishing part.

## 2. Firefox with the "company CA"

1. Firefox → Settings → General → Network Settings → **Manual proxy configuration**: HTTP proxy `127.0.0.1`,
   port `8080`, tick **Also use this proxy for HTTPS**. Use a separate profile (`firefox -P`) so your normal
   browsing is untouched.
2. Open `http://mitm.it` and download the Firefox certificate, or use `certs/mitmproxy-ca-cert.pem` (created on
   the first start). Settings → Privacy & Security → Certificates → View Certificates → Authorities →
   **Import**, tick **Trust this CA to identify websites**. Never commit or share `certs/`.

Alternative without touching your Firefox: `http://localhost:5800` is a Firefox in a container; there use proxy
host `proxy`, port `8080`, and import the CA the same way.

## 3. Demo script (about 5 minutes)

1. **Normal browsing works**: open `https://www.wikipedia.org`. Click the padlock: the certificate is issued by
   *mitmproxy*, i.e. the company gateway can read HTTPS. Show the lines added to `captures/verdicts.jsonl`.
2. **Local demo pages** at `http://demo-site:8090/` (served by the `demo-site` container, no internet needed):
   * `intranet-login.html`: an ordinary login page → allowed.
   * `office365-signin.html`: Microsoft look-alike phishing kit → **blocked at the HTML/JS check**. The block
     page shows the URL score, the HTML score, the fused score and the model's indicators.
   * `account-review.html`: borderline page → allowed but `unsure`. Type any user and password and press
     Continue: the demo server shows what it received, a `CANARY_...` value instead of the password.
3. **URL-only block**: `http://paypal-login-security-update.xyz/verify` is blocked before any connection is made
   (stage URL), if the URL model scores it ≥ 0.7.
4. **Live phishing** (optional; internet, Web Shield paused):
   `python demo/demo_check.py --fetch-openphish 10` appends fresh OpenPhish URLs to `demo/urls.txt` and runs the
   whole list through the proxy, printing one row per URL and a summary (phishing blocked x/y, benign blocked
   x/y). With `SINKHOLE=1` the real servers are never contacted (then only the URL stage can block).

## Tuning

| Variable | Default | Effect |
|---|---|---|
| `HTML_WEIGHT` | 0.6 | weight of the HTML model in the fused score |
| `BAND_LOW`, `BAND_HIGH` | 0.3, 0.7 | band limits for the fused score |
| `URL_BLOCK_BAND` | phishing | `unsure` blocks on the URL alone from 0.3 (more false positives); `off` leaves all blocking to the HTML stage |
| `HTML_OVERRIDE` | 0.9 | HTML score that blocks on its own, whatever the URL score |
| `ALLOWLIST_FILE` | backend/allowlist.txt | trusted domains, empty file = score everything |
| `HTML_CHECK` (proxy) / `HTML_MODEL` (backend) | 1 | `0` turns the HTML stage off (URL model only), for comparisons |
| `CANARY` | 1 | `0` forwards passwords untouched |

## Known limitations (worth saying in the presentation)

* The HTML model was trained on 1,300 pages; very simple pages (few links, no scripts) look like phishing to it
  (homepage-vs-kit bias, see `phishing_detection/models/html_xgb/report.md`).
* The URL model has false positives on long benign URLs, which is why the URL stage only blocks at ≥ 0.7.
* The HTML stage sees the HTML the server returned, not what JavaScript builds afterwards.
* Canary passwords are generated but not yet stored or watched for reuse. On a legitimate site that ends up
  `unsure` (and is not allow-listed) the login fails, because the site receives the canary.
* The first request after starting the stack can take a few seconds (models loading); open one page before
  the demo.
