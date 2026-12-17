"""AI Prompt Web App (Task 3): Flask + SQLite history + real/mock provider modes."""
import csv
import hmac
import io
import os
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path

import nh3
from markdown_it import MarkdownIt
from flask import Flask, Response, abort, g, jsonify, render_template, request, session

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:  # pragma: no cover
    pass

from providers import TEMPLATES, ProviderError, active_mode, get_response

BASE_DIR = Path(__file__).resolve().parent
PAGE_SIZE = 20
MARKDOWN = MarkdownIt("commonmark", {"html": True}).enable("table")


def render_markdown(text):
    """Markdown to HTML, then sanitised: the AI reply is untrusted text."""
    if not text:
        return ""
    tags = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "br", "hr", "ul", "ol", "li", "strong", "em", "code", "pre",
            "blockquote", "table", "thead", "tbody", "tr", "th", "td", "a"}
    return nh3.clean(MARKDOWN.render(text), tags=tags, attributes={"a": {"href"}})


def create_app(test_config=None):
    app = Flask(__name__)
    db_path = Path(os.getenv("DATABASE_PATH", "instance/history.db"))
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=str(db_path if db_path.is_absolute() else BASE_DIR / db_path),
        GROQ_API_KEY=os.getenv("GROQ_API_KEY", "").strip(),
        GROQ_MODEL=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
        ANTHROPIC_API_KEY=os.getenv("ANTHROPIC_API_KEY", "").strip(),
        ANTHROPIC_MODEL=os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5"),
        AI_TIMEOUT_SECONDS=float(os.getenv("AI_TIMEOUT_SECONDS", "30")),
        MAX_PROMPT_CHARS=int(os.getenv("MAX_PROMPT_CHARS", "4000")),
        FORCE_MOCK=os.getenv("AI_PROVIDER", "").lower() == "mock",
        MAX_CONTENT_LENGTH=256 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(app.config["DATABASE"]) as con:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS prompt_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                prompt TEXT NOT NULL,
                template TEXT NOT NULL,
                provider_mode TEXT NOT NULL,
                response TEXT,
                status TEXT NOT NULL            -- success | error | timeout
            );
            CREATE INDEX IF NOT EXISTS idx_history_created ON prompt_history(created_at);""")

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close(_exc):
        d = g.pop("db", None)
        if d is not None:
            d.close()

    app.add_template_filter(render_markdown, "markdown")

    @app.context_processor
    def inject():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return {"csrf_token": session["csrf"], "templates": TEMPLATES, "mode": active_mode(app.config),
                "max_chars": app.config["MAX_PROMPT_CHARS"]}

    def csrf_ok():
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        return bool(sent) and hmac.compare_digest(sent, session.get("csrf", ""))

    def wants_json():
        return request.headers.get("X-Requested-With") == "fetch" or request.accept_mimetypes.best == "application/json"

    def reply(http_status, status, message, response=None, form=None):
        if wants_json():
            return jsonify({"status": status, "message": message, "response": response,
                            "html": render_markdown(response)}), http_status
        return render_template("index.html", status=status, message=message, response=response,
                               response_html=render_markdown(response), form=form or {}), http_status

    @app.get("/")
    def index():
        return render_template("index.html", status=None, message=None, response=None, form={})

    @app.post("/ask")
    def ask():
        if not csrf_ok():
            return reply(400, "error", "Your session expired. Reload the page and try again.")
        prompt = (request.form.get("prompt") or "").strip()
        template = request.form.get("template", "general")
        form = {"prompt": prompt, "template": template}
        if template not in TEMPLATES:
            return reply(400, "error", "Unknown prompt template.", form=form)
        if not prompt:
            return reply(400, "error", "Please type a prompt before submitting.", form=form)
        if len(prompt) > app.config["MAX_PROMPT_CHARS"]:
            return reply(413, "error", f"Your prompt is too long ({len(prompt)} characters). "
                                       f"The limit is {app.config['MAX_PROMPT_CHARS']}.", form=form)
        mode, status, text, http_status, message = active_mode(app.config), "success", None, 200, "Done."
        try:
            text, mode = get_response(prompt, template, app.config)
        except ProviderError as exc:
            status, message, http_status = exc.status, exc.user_message, (504 if exc.status == "timeout" else 502)
            text = None
        db().execute("INSERT INTO prompt_history (created_at,prompt,template,provider_mode,response,status) VALUES (?,?,?,?,?,?)",
                     (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), prompt, template, mode, text or message, status))
        db().commit()
        return reply(http_status, "success" if status == "success" else "error", message, response=text, form=form)

    def history_rows(q, limit=None, offset=0):
        sql, args = "SELECT * FROM prompt_history", []
        if q:
            esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            sql += " WHERE prompt LIKE ? ESCAPE '\\' OR response LIKE ? ESCAPE '\\'"
            args += [f"%{esc}%"] * 2
        sql += " ORDER BY id DESC"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            args += [limit, offset]
        return db().execute(sql, args).fetchall()

    @app.get("/history")
    def history():
        q = request.args.get("q", "").strip()
        try:
            page = max(1, int(request.args.get("page", "1")))
        except ValueError:
            page = 1
        total = len(history_rows(q))
        rows = history_rows(q, PAGE_SIZE, (page - 1) * PAGE_SIZE)
        usage = db().execute("SELECT template, COUNT(*) c FROM prompt_history GROUP BY template ORDER BY c DESC").fetchall()
        return render_template("history.html", rows=rows, q=q, page=page, total=total,
                               pages=max(1, -(-total // PAGE_SIZE)), usage=usage)

    @app.get("/history/export.csv")
    def export_history():
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["id", "created_at", "template", "provider_mode", "status", "prompt", "response"])
        for r in history_rows(request.args.get("q", "").strip()):
            cells = [r["id"], r["created_at"], r["template"], r["provider_mode"], r["status"], r["prompt"], r["response"]]
            w.writerow(["'" + c if isinstance(c, str) and c[:1] in "=+@-" else c for c in cells])
        return Response(out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=prompt_history.csv"})

    @app.errorhandler(404)
    def nf(_e):
        return render_template("index.html", status="error", message="Page not found.", response=None, form={}), 404

    @app.errorhandler(413)
    def big(_e):
        return reply(413, "error", "The request is too large.")

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "5001")),
            debug=os.getenv("FLASK_DEBUG", "0") == "1")