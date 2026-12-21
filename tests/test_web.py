import json
import time
import urllib.error
import urllib.request

import pytest
from mock_ollama import MockOllama

from vulnboard.cli import make_collector
from vulnboard.config import Config
from vulnboard.metrics import render
from vulnboard.web.server import WebApp, make_server

TOKEN = "test-token-123"


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with MockOllama() as ollama:
        cfg = Config(source="demo", db_path=str(tmp_path_factory.mktemp("db") / "vb.db"),
                     ollama_host=ollama.url)
        col = make_collector(cfg)
        app = WebApp(cfg, col, TOKEN, start_loop=False)
        srv = make_server(app, "127.0.0.1", 0)
        import threading
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{srv.server_address[1]}", ollama, app
        srv.shutdown()


def call(base, path, method="GET", body=None, token=TOKEN, csrf=True):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if method == "POST" and csrf:
        req.add_header("X-Vulnboard", "1")
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if r.headers.get_content_type() == "application/json" else raw.decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_auth_required(server):
    base, _, _ = server
    assert call(base, "/api/summary", token=None)[0] == 401
    assert call(base, "/api/summary", token="wrong")[0] == 401
    assert call(base, "/api/scan", "POST", {}, csrf=False)[0] == 403


def test_metrics_and_health_open(server):
    base, _, _ = server
    code, text = call(base, "/metrics", token=None)
    assert code == 200
    for name in ("vulnboard_app_vulnerabilities", "vulnboard_base_image_upgrade_impact",
                 "vulnboard_sla_breaches", "vulnboard_mttr_days", "vulnboard_cve_affected_apps"):
        assert f"# TYPE {name} gauge" in text
    assert 'severity="UNKNOWN"' not in text.split("vulnboard_app_vulnerabilities")[2][:5000]
    assert call(base, "/healthz", token=None)[1]["ready"] is True


def test_summary_status_details(server):
    base, _, _ = server
    code, s = call(base, "/api/summary")
    assert code == 200 and s["totals"]["apps"] == 90 and len(s["trend"]) > 30
    st = call(base, "/api/status")[1]
    assert st["ollama"] == "0.12.0-mock" and st["source"] == "demo" and st["auth"] is True
    app = s["apps"][0]["key"]
    d = call(base, f"/api/apps/{app}")[1]
    assert d["findings"] and d["plan"]["steps"]
    b = s["base_images"][0]["name"]
    bd = call(base, "/api/base/" + urllib.request.quote(b, safe=""))[1]
    assert bd["findings"] and bd["plan"]["upgrades"] and bd["apps"]
    assert call(base, "/api/base/nope")[0] == 404


def test_advise_with_mock_ollama(server):
    base, ollama, _ = server
    b = call(base, "/api/summary")[1]["base_images"][0]["name"]
    code, _ = call(base, "/api/advise", "POST", {"kind": "base", "target": b})
    assert code == 202
    for _ in range(50):
        adv = call(base, "/api/advice?kind=base&target=" + urllib.request.quote(b, safe=""))[1]["advice"]
        if adv and adv["status"] in ("done", "failed"):
            break
        time.sleep(0.1)
    assert adv["status"] == "done", adv
    assert adv["result"]["priority"] == "now"
    prompt = ollama.calls[-1]["messages"][-1]["content"]
    assert f"Base image: {b}" in prompt and "CVE-" in prompt
    assert call(base, "/api/advise", "POST", {"kind": "base", "target": "nope"})[0] == 404
    assert call(base, "/api/advise", "POST", {"kind": "x", "target": b})[0] == 400


def test_token_in_url_becomes_cookie(server):
    base, _, _ = server
    req = urllib.request.Request(base + "/?token=" + TOKEN)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(NoRedirect)
    try:
        opener.open(req)
    except urllib.error.HTTPError as e:
        assert e.code == 303 and "vulnboard_token=" + TOKEN in e.headers["Set-Cookie"]


def test_metrics_render_escapes_labels():
    class C:
        def __init__(self):
            self.cfg = Config()
            self.summary = {"ready": False}
    assert "vulnboard_ready 0" in render(C())


# ---------- token IP allowlist and token login off with SSO ----------
class _SsoStub:
    """Just enough of the OIDC client for the handler: nobody is signed in through it."""
    cookie = "sso_session"
    issuer = "https://sso.example.test/"

    def user(self, sid):
        return None

    def session(self, sid):
        return None


def test_token_ip_allowlist(server, monkeypatch):
    base = server[0]
    monkeypatch.delenv("VULNBOARD_API_ALLOWED_IPS", raising=False)
    assert call(base, "/api/summary")[0] == 200  # off by default
    monkeypatch.setenv("VULNBOARD_API_ALLOWED_IPS", "203.0.113.0/24")  # the test client is 127.0.0.1
    assert call(base, "/api/summary")[0] == 401
    monkeypatch.setenv("VULNBOARD_API_ALLOWED_IPS", "10.0.0.0/8, 127.0.0.1")
    assert call(base, "/api/summary")[0] == 200
    monkeypatch.setenv("VULNBOARD_API_ALLOWED_IPS", "not-an-ip")  # only bad entries: nobody
    assert call(base, "/api/summary")[0] == 401
    monkeypatch.setenv("VULNBOARD_API_ALLOWED_IPS", "203.0.113.0/24")
    assert call(base, "/api/login", "POST", {"token": TOKEN}, token=None)[0] == 403


def test_token_allowlist_proxy_header(server, monkeypatch):
    base = server[0]
    monkeypatch.setenv("VULNBOARD_API_ALLOWED_IPS", "198.51.100.7")
    monkeypatch.setenv("VULNBOARD_TRUST_PROXY", "1")

    def get(xff):
        req = urllib.request.Request(base + "/api/summary", headers={"Authorization": f"Bearer {TOKEN}",
                                                                    "X-Forwarded-For": xff})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
    assert get("1.2.3.4, 198.51.100.7") == 200  # last entry = added by the proxy
    assert get("198.51.100.7, 1.2.3.4") == 401  # forged first entry
    monkeypatch.delenv("VULNBOARD_TRUST_PROXY")
    assert get("1.2.3.4, 198.51.100.7") == 401  # header ignored without the option


def test_web_token_login_is_off_with_sso(server):
    base, _, app = server
    assert call(base, "/api/login-info", token=None)[1]["sso"] is False
    app.oidc = _SsoStub()
    try:
        assert call(base, "/api/login-info", token=None)[1] == {"sso": True, "sso_url": "/auth/login"}
        assert call(base, "/api/login", "POST", {"token": TOKEN}, token=None)[0] == 403
        assert call(base, "/api/summary", token=TOKEN)[0] == 200  # Bearer for scripts still works
    finally:
        del app.oidc
