# Task 3 – AI Prompt Web App

Single-page Flask app: choose a template, type a prompt, get a response, and keep a searchable history in SQLite.

## Setup and run

```bash
cd task-3-ai-prompt-app
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                   # optional
python app.py                                          # http://127.0.0.1:5001  (mock mode, no key needed)
python -m pytest -q                                    # tests (pip install pytest)
```

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | *(empty)* | present → **real API mode**; empty → **mock mode** |
| `ANTHROPIC_MODEL` | `claude-sonnet-5-5` | model name sent to the API (change if your account uses another) |
| `AI_PROVIDER` | – | `mock` forces mock mode even if a key exists |
| `AI_TIMEOUT_SECONDS` | `30` | provider call timeout |
| `MAX_PROMPT_CHARS` | `4000` | oversize limit |
| `SECRET_KEY`, `DATABASE_PATH`, `HOST`, `PORT`, `FLASK_DEBUG` | see `.env.example` | |

## Provider and mock mode

* **Real mode** calls the Anthropic Messages API (`POST https://api.anthropic.com/v1/messages`) with the `requests` library; each template adds a system prompt (summarize, ELI5, network troubleshooting, code review, general).
* **Mock mode** returns a deterministic placeholder built from the template name, word/character counts, a preview and a SHA-256 short hash of template+prompt – the same input always gives the same text, so it is testable and demo-able offline. The header badge shows which mode is active.

## Behaviour

* `POST /ask` validates input: empty → 400 "Please type a prompt…", too long → 413, unknown template → 400, missing CSRF → 400.
* Provider problems become friendly messages: timeout (504), bad key / rate limit / unknown model / 5xx / network failure / malformed reply (502). Failures are still saved to history with status `error`/`timeout`; validation rejections (empty/oversize) are not saved.
* `/history`: newest first, 20 per page, keyword search over prompt and response, usage counter per template, **CSV export** (`/history/export.csv?q=…`) – the optional bonuses.
* The page works without JavaScript (normal form post); with JavaScript it uses `fetch`, a character counter and a "Thinking…" button state.

## Limitations / troubleshooting

* **Real API mode was not run against the live API during development** (no key available). The request/response handling and all error paths are covered by tests with a mocked HTTP layer; please try it once with your key.
* Badge says "Mock" although you set a key → check `.env` is in the app folder and `AI_PROVIDER` is not `mock`. "rejected the API key" → wrong/expired key. "model was not found" → set `ANTHROPIC_MODEL`.
* Slow answers are cut off after `AI_TIMEOUT_SECONDS`. The dev server handles requests sequentially-ish; use gunicorn/waitress for more than one user.
* No streaming, no multi-turn conversation, no authentication.

## Evidence

`screenshots/`: home, empty-input error, successful prompt (mock), oversized-prompt error, history, history search.
