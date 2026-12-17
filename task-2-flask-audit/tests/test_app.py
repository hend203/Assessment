import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app  # noqa: E402
from config_parser import parse_config  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[1] / "sample_data"


@pytest.fixture()
def client(tmp_path):
    # Explicit config overrides .env so tests never call a real AI provider.
    app = create_app({
        "DATABASE": str(tmp_path / "t.db"),
        "TESTING": True,
        "AI_PROVIDER": "mock",
        "GROQ_API_KEY": "",
        "ANTHROPIC_API_KEY": "",
    })
    c = app.test_client()
    c.token = re.search(r'csrf_token" value="(\w+)"', c.get("/upload").get_data(True)).group(1)
    return c


def test_parsers_extract_expected_fields():
    r1 = parse_config((SAMPLES / "configs/R1_Cisco.txt").read_text())
    assert r1["hostname"] == "R1" and r1["loopback0"]["ip"] == "10.0.0.1" and r1["ospf"]["areas"] == ["0"]
    r3 = parse_config((SAMPLES / "configs/R3_Juniper.txt").read_text())
    assert r3["vendor"] == "juniper" and r3["bgp"]["neighbors"][0]["ip"] == "10.0.0.4" and r3["acls"][0]["name"] == "PROTECT-RE"
    r5 = parse_config((SAMPLES / "configs/R5_Huawei.txt").read_text())
    assert r5["bgp"]["asn"] == "65000" and len(r5["bgp"]["neighbors"]) == 2
    r6 = parse_config((SAMPLES / "configs/R6_Cisco_2.txt").read_text())
    assert r6["loopback0"]["present"] is False


def test_samples_produce_expected_validation_failures(client):
    client.post("/load-samples", data={"csrf_token": client.token})
    html = client.get("/dashboard?status=FAIL").get_data(True)
    for expected in ("Loopback0 is missing", "Duplicate IP", "different OSPF areas", "shared by 3 devices"):
        assert expected in html
    assert "R2" in client.get("/device/R2").get_data(True)
    assert client.get("/device/UNKNOWN").status_code == 404


def test_csrf_upload_validation_and_exports(client):
    assert client.post("/upload", data={}).status_code == 400                   # no CSRF token
    r = client.post("/upload", data={"csrf_token": client.token}, follow_redirects=True)
    assert "Choose at least one" in r.get_data(True)
    from io import BytesIO
    r = client.post("/upload", data={"csrf_token": client.token, "configs": (BytesIO(b"x"), "evil.exe")}, follow_redirects=True)
    assert "unsupported file type" in r.get_data(True)
    r = client.post("/upload", data={"csrf_token": client.token, "configs": (BytesIO(b"random text"), "x.txt")}, follow_redirects=True)
    assert "could not be imported" in r.get_data(True)
    client.post("/load-samples", data={"csrf_token": client.token})
    assert client.get("/export").data.startswith(b"Hostname,Check_Name")
    assert client.get("/export?format=xlsx").data[:2] == b"PK"
    assert client.get("/export?table=nope").status_code == 400


def test_ai_assistant_offline_and_llm_paths(client, monkeypatch):
    import ai_assistant
    monkeypatch.setenv("AI_PROVIDER", "mock")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    client.post("/load-samples", data={"csrf_token": client.token})
    r = client.post("/assistant", data={"csrf_token": client.token, "scope": ""})
    html = r.get_data(True)
    assert "offline rule-based" in html and "Create Loopback0" in html and "interface Loopback0" in html
    assert "<h1>Audit report" in html and "<h2>2. Priority actions</h2>" in html and "<pre><code>" in html and "<ol>" in html
    assert "separate issue" in html or "likely trigger" in html
    assert client.post("/assistant", data={"csrf_token": client.token, "scope": "R6"}).status_code == 200

    class R:
        def __init__(self, code=200, js=None): self.status_code, self._j = code, js
        def json(self): return self._j
    seen = {}
    def groq(url, **k):
        seen["url"] = url
        return R(200, {"choices": [{"message": {"content": "REPORT FROM GROQ"}}]})
    client.application.config.update(AI_PROVIDER="groq", GROQ_API_KEY="groq-k", ANTHROPIC_API_KEY="")
    monkeypatch.setattr(ai_assistant.requests, "post", groq)
    assert "REPORT FROM GROQ" in client.post("/assistant", data={"csrf_token": client.token}).get_data(True)
    assert seen["url"].endswith("/chat/completions")
    monkeypatch.setattr(ai_assistant.requests, "post", lambda *a, **k: R(200, {"content": [{"type": "text", "text": "REPORT FROM CLAUDE"}]}))
    client.application.config.update(AI_PROVIDER="anthropic", GROQ_API_KEY="", ANTHROPIC_API_KEY="k")
    assert "REPORT FROM CLAUDE" in client.post("/assistant", data={"csrf_token": client.token}).get_data(True)
    client.application.config.update(AI_PROVIDER="groq", GROQ_API_KEY="groq-k", ANTHROPIC_API_KEY="")
    def boom(*a, **k): raise ai_assistant.requests.exceptions.Timeout()
    monkeypatch.setattr(ai_assistant.requests, "post", boom)
    html = client.post("/assistant", data={"csrf_token": client.token}).get_data(True)
    assert "timed out" in html and "Audit report" in html
    monkeypatch.setattr(ai_assistant.requests, "post", lambda *a, **k: R(429, {}))
    assert "rate-limiting" in client.post("/assistant", data={"csrf_token": client.token}).get_data(True)


def test_ai_report_markdown_is_sanitised(client, monkeypatch):
    import ai_assistant
    client.post("/load-samples", data={"csrf_token": client.token})
    evil = "# Report\n\n<script>alert(1)</script>\n\n[x](javascript:alert(1)) ![i](http://evil.example/a.png)\n\n```\ninterface Loopback0\n```"
    class R:
        status_code = 200
        def json(self): return {"choices": [{"message": {"content": evil}}]}
    client.application.config.update(AI_PROVIDER="groq", GROQ_API_KEY="k", ANTHROPIC_API_KEY="")
    monkeypatch.setattr(ai_assistant.requests, "post", lambda *a, **k: R())
    html = client.post("/assistant", data={"csrf_token": client.token}).get_data(True)
    assert "<h1>Report</h1>" in html and "<pre><code>interface Loopback0" in html
    assert "<script>alert" not in html and "<img" not in html and 'href="javascript' not in html