import re
import sys
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import providers  # noqa: E402
from app import create_app  # noqa: E402


class FakeResp:
    def __init__(self, code, payload):
        self.status_code, self._p = code, payload

    def json(self):
        return self._p


@pytest.fixture()
def client(tmp_path):
    app = create_app({"DATABASE": str(tmp_path / "h.db"), "TESTING": True, "ANTHROPIC_API_KEY": "", "GROQ_API_KEY": "", "FORCE_MOCK": False})
    c = app.test_client()
    c.app = app
    c.token = re.search(r'csrf_token" value="(\w+)"', c.get("/").get_data(True)).group(1)
    return c


def ask(c, prompt, template="general"):
    return c.post("/ask", data={"prompt": prompt, "template": template, "csrf_token": c.token},
                  headers={"X-Requested-With": "fetch", "Accept": "application/json"})


def test_mock_mode_is_deterministic_and_saved(client):
    a, b = ask(client, "Explain OSPF"), ask(client, "Explain OSPF")
    assert a.status_code == 200 and a.json["response"] == b.json["response"] and "MOCK" in a.json["response"]
    assert "Explain OSPF" in client.get("/history?q=ospf").get_data(True)


def test_validation_messages(client):
    assert ask(client, "   ").status_code == 400
    r = ask(client, "x" * 5000)
    assert r.status_code == 413 and "too long" in r.json["message"]
    assert client.post("/ask", data={"prompt": "hi"}).status_code == 400   # missing CSRF


@pytest.mark.parametrize("effect,code,text", [
    (requests.exceptions.Timeout(), 504, "longer than"),
    (FakeResp(401, {}), 502, "rejected the API key"),
    (FakeResp(429, {}), 502, "rate-limiting"),
    (FakeResp(200, {"content": [{"type": "text", "text": "hi from api"}]}), 200, "hi from api"),
])
def test_real_mode_error_handling(client, monkeypatch, effect, code, text):
    client.app.config["ANTHROPIC_API_KEY"] = "test-key"

    def fake_post(*a, **k):
        if isinstance(effect, Exception):
            raise effect
        return effect
    monkeypatch.setattr(providers.requests, "post", fake_post)
    r = ask(client, "ping")
    assert r.status_code == code and text in (r.json["response"] or r.json["message"])


def test_groq_mode(client, monkeypatch):
    client.app.config["GROQ_API_KEY"] = "test-key"
    ok = FakeResp(200, {"choices": [{"message": {"content": "hi from groq"}}]})
    monkeypatch.setattr(providers.requests, "post", lambda *a, **k: ok)
    assert ask(client, "ping").json["response"] == "hi from groq"


def test_markdown_is_rendered_and_sanitised():
    from app import render_markdown
    html = render_markdown("## Title\n\n**bold**\n<script>alert(1)</script>\n\n[x](javascript:alert(1))")
    assert "<h2>Title</h2>" in html and "<strong>bold</strong>" in html
    assert "<script" not in html and 'href="javascript' not in html


def test_history_renders_markdown(client, monkeypatch):
    client.app.config["GROQ_API_KEY"] = "test-key"
    ok = FakeResp(200, {"choices": [{"message": {"content": "**bold** <script>x</script>"}}]})
    monkeypatch.setattr(providers.requests, "post", lambda *a, **k: ok)
    ask(client, "ping")
    page = client.get("/history").get_data(True)
    assert "<strong>bold</strong>" in page and "<script>x" not in page