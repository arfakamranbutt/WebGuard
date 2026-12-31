# WebGuard

Passive public website security scanner that translates HTTP header, TLS certificate, cookie, and DNS checks into plain English.

## Project Structure

```text
webguard/
├── app.py                  Flask server, API routes, security headers, cron endpoint
├── db.py                   Neon Postgres persistence, history, diff engine, rate limiting
├── scanner/
│   ├── __init__.py         Parallel scan orchestrator
│   ├── ssrf.py             URL normalization, SSRF guardrails, safe fetching
│   ├── checks_http.py      HTTPS, security headers & cookie checks
│   ├── checks_tls.py       TLS certificate validity & expiry checks
│   ├── checks_dns.py       SPF & DMARC email spoofing checks
│   ├── kb_and_scorer.py    Stack detection, fix snippets & grading logic
│   └── plain_guide.py      Plain-English explanations & verdict builder
├── templates/
│   └── index.html          Report UI template
├── static/
│   ├── style.css           Dark theme & print-friendly PDF styles
│   └── app.js              Client rendering, filters, history chart & API calls
├── vercel.json             Daily Vercel Cron configuration
├── requirements.txt
└── .gitignore