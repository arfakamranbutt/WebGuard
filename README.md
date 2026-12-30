# WebGuard

Basic website security scanner with plain-language explanations.

    webguard/
    ├── app.py              Flask server: URL validation, checks, /api/scan
    ├── templates/
    │   └── index.html      Page, styles and JavaScript
    ├── requirements.txt
    ├── .gitignore
    └── README.md

## Run locally (Python 3.10+)

    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    python app.py

Open http://127.0.0.1:5000

## Deploy to Vercel

No `vercel.json` is needed: Vercel detects the `app` variable in `app.py`.

- **From GitHub:** push this folder to a repository, then import it at https://vercel.com/new
- **From the terminal:** `npm i -g vercel`, then run `vercel` inside this folder

## How it works

1. The page sends the address to `POST /api/scan`.
2. `normalize_url` validates it and adds `https://` if needed.
3. `fetch` makes one ordinary GET request (redirects followed, 6 s timeout).
4. Each `check_*` function reads the response and returns a finding.
5. JavaScript turns the findings into colour-coded cards.

To add a check, write a `check_*` function and add it to `HEADER_CHECKS`.

## Limitations (worth saying in the presentation)

- It only checks that protections are present, not how strong they are.
- It looks at one page, not the whole website.
- Some sites block automated visits or answer differently to cloud servers.
- Private and internal addresses are refused, so it cannot scan `localhost`.
