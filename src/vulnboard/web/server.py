"""`vulnboard serve`: the dashboard, its JSON API and /metrics.

Design notes (the same as the sibling tools helmreview and ansreview)
--------------------------------------------------------------------
* Standard library only (http.server), no CDN assets: it runs on an air-gapped box.
* Locked down by default: every API call needs the access token (cookie or Bearer), POSTs need the
  X-Vulnboard header (no cross-site form posts), and the Ollama host can never be set from the
  browser. /metrics and /healthz stay open for Prometheus and probes, unless VULNBOARD_METRICS_TOKEN
  is set; then /metrics wants that as a Bearer token.
* Scans run in a background thread on a timer (scan_interval) and on demand (Rescan).
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .. import __version__
from ..advisor import Advisor, quick_plan_app, quick_plan_base
from ..metrics import CONTENT_TYPE, render

log = logging.getLogger("vulnboard.web")

import requests

from . import netacl
from .oidc import OIDC, OIDCError

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_FILES = {"/": ("index.html", "text/html; charset=utf-8"),
                "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                "/app.css": ("app.css", "text/css; charset=utf-8"),
                "/favicon.svg": ("favicon.svg", "image/svg+xml")}
COOKIE = "vulnboard_token"
CSRF_HEADER = "X-Vulnboard"
MAX_BODY = 16 * 1024
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
PLACEHOLDER_TOKENS = {"change-me", "changeme", "change_me", "secret", "token"}
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                "img-src 'self' data:; connect-src 'self'; "
                                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def is_loopback(bind: str) -> bool:
    if bind == "localhost":
        return True
    try:
        return ipaddress.ip_address(bind).is_loopback
    except ValueError:
        return False


class WebApp:
    def __init__(self, cfg, collector, token: str | None, metrics_token: str | None = None,
                 start_loop: bool = True):
        self.cfg = cfg
        self.collector = collector
        self.store = collector.store
        self.token = token
        self.metrics_token = metrics_token
        self.advisor = Advisor(cfg, collector)
        self.stop = threading.Event()
        self._ollama: tuple[float, dict] = (0.0, {})
        self._trivy: str | None = None
        if start_loop and cfg.source != "demo":
            threading.Thread(target=collector.loop, args=(self.stop,), daemon=True, name="scan-loop").start()

    def check_token(self, candidate: str | None) -> bool:
        if self.token is None:
            return True
        return bool(candidate) and hmac.compare_digest(candidate.encode(), self.token.encode())

    # ---- status ------------------------------------------------------------
    def ollama_status(self) -> dict:
        when, cached = self._ollama
        if time.time() - when < 30:
            return cached
        client = self.advisor.client()
        try:
            st = {"ollama": client.version(), "models": sorted(client.models()), "ollama_error": ""}
        except Exception as exc:  # noqa: BLE001 - shown in the UI, never fatal
            msg = str(exc)
            if "Connection refused" in msg or "NewConnectionError" in msg or "Max retries" in msg:
                msg = f"cannot connect to {self.cfg.ollama_host}"
            st = {"ollama": "", "models": [], "ollama_error": msg[:200]}
        self._ollama = (time.time(), st)
        return st

    def trivy_version(self) -> str:
        if self._trivy is None:
            from ..cli import trivy_version
            self._trivy = trivy_version(self.cfg) or ""
        return self._trivy

    def status(self) -> dict:
        c = self.collector
        return {"version": __version__, "ready": bool(c.summary.get("ready")), "source": self.cfg.source,
                "running": c.running, "last_run": c.last_run, "duration": round(c.last_duration, 1),
                "scan_interval": self.cfg.scan_interval, "errors": len(c.scan_errors),
                "trivy": "demo" if self.cfg.source == "demo" else self.trivy_version(),
                "trivy_server": self.cfg.trivy_server, "model": self.cfg.model,
                "ollama_host": self.cfg.ollama_host, "language": self.cfg.language,
                "auth": self.token is not None, "advice_queue": self.store.advice_queue(),
                **self.ollama_status()}

    # ---- data ----------------------------------------------------------------
    def summary(self) -> dict:
        data = dict(self.collector.summary)
        if data.get("ready"):
            data["scan"] = {**data["scan"], "running": self.collector.running}
        return data

    def app_detail(self, key: str) -> dict:
        app = next((a for a in self.collector.summary.get("apps", []) if a["key"] == key), None)
        if not app:
            raise ApiError(404, f"unknown app {key}")
        rows = [dict(r) for r in self.store.open_findings() if r["app_key"] == key]
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        rows.sort(key=lambda r: (order.index(r["severity"]), r["cve"]))
        return {"app": app, "findings": rows, "plan": quick_plan_app(app, rows),
                "advice": self.store.latest_advice("app", key)}

    def base_detail(self, name: str) -> dict:
        d = self.collector.base_details.get(name)
        if not d:
            raise ApiError(404, f"unknown base image {name}")
        b = next(x for x in self.collector.summary["base_images"] if x["name"] == name)
        return {"base": b, **d, "plan": quick_plan_base(d, self.cfg.sla_days),
                "advice": self.store.latest_advice("base", name)}

    def rescan(self) -> dict:
        if self.cfg.source == "demo":
            return {"status": "demo data; nothing to scan"}
        if self.collector.running:
            return {"status": "already running"}
        threading.Thread(target=self.collector.run_once, daemon=True, name="scan-now").start()
        return {"status": "started"}


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, app: WebApp, verbose: bool):
        self.app = app
        self.verbose = verbose
        super().__init__(addr, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "vulnboard"
    sys_version = ""

    @property
    def app(self) -> WebApp:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):
        if self.server.verbose:  # type: ignore[attr-defined]
            super().log_message(fmt, *args)

    # ---- plumbing
    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, data, extra: dict | None = None):
        self._send(status, json.dumps(data, ensure_ascii=False, default=str).encode("utf-8"),
                   "application/json; charset=utf-8", extra)

    def _token(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:].strip()
        if self._sso_on():  # the cookie belongs to the token login of the web page, which is off with SSO
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            return None
        morsel = jar.get(COOKIE)
        return morsel.value if morsel else None

    def _sso_on(self) -> bool:
        """Single sign-on (OIDC) is set up: the web page then offers only SSO."""
        return self._oidc() is not None

    def _token_ok(self, candidate: str | None) -> bool:
        """The token is right and (when VULNBOARD_API_ALLOWED_IPS is set) the request comes from a listed address."""
        if not self.app.check_token(candidate):
            return False
        if getattr(self.app, "token", None) is None:
            return True
        return netacl.ip_allowed(netacl.client_ip(self.client_address[0], self.headers))

    def _web_token_login(self, candidate: str | None):
        """The token login of the web page (token in the URL or the login form). Off while single sign-on is on;
        scripts keep using `Authorization: Bearer`."""
        if self._sso_on():
            raise ApiError(403, "token login is off while single sign-on is on (scripts: Authorization: Bearer)")
        if not self.app.check_token(candidate):
            time.sleep(0.5)
            raise ApiError(401, "wrong access token")
        if not self._token_ok(candidate):
            raise ApiError(403, "the access token may not be used from your IP address")

    def _cookie_header(self, token: str) -> str:
        return f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict"

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self.close_connection = True
            raise ApiError(413, "request too large")
        self._raw = self.rfile.read(length) if length else b""

    def _body(self) -> dict:
        raw = getattr(self, "_raw", b"")
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            raise ApiError(400, "body must be JSON") from None
        if not isinstance(data, dict):
            raise ApiError(400, "body must be a JSON object")
        return data

    def _check_post(self):
        if self.headers.get(CSRF_HEADER) != "1":
            raise ApiError(403, f"missing {CSRF_HEADER} header")
        origin = self.headers.get("Origin")
        if origin and origin != "null" and urlsplit(origin).netloc != self.headers.get("Host", ""):
            raise ApiError(403, "cross-origin request refused")

    # ---- dispatch
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    # ---- single sign-on (optional OIDC, see oidc.py)
    def _oidc(self):
        return getattr(self.app, "oidc", None)

    def _sid(self) -> str | None:
        oidc = self._oidc()
        if oidc is None:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            return None
        morsel = jar.get(oidc.cookie)
        return morsel.value if morsel else None

    def _oidc_user(self) -> str | None:
        oidc = self._oidc()
        return oidc.user(self._sid()) if oidc is not None else None

    def _signed_in(self) -> bool:
        if self._oidc_user():
            return True
        authed = getattr(self, "_authed", None)
        return authed() if authed else self._token_ok(self._token())

    def _auth_route(self, path: str, qs: dict):
        oidc = self._oidc()
        if oidc is None:
            raise ApiError(404, "single sign-on is not configured")
        try:
            if path == "/auth/login":
                nxt = (qs.get("next") or ["/"])[0]
                return self._send(302, b"", "text/plain", {"Location": oidc.login_url(nxt)})
            if path == "/auth/callback":
                sid, nxt = oidc.callback({k: v[0] for k, v in qs.items()})
                return self._send(302, b"", "text/plain",
                                  {"Location": nxt, "Set-Cookie": oidc.cookie_header(sid)})
            where = oidc.logout(self._sid())
            return self._send(302, b"", "text/plain",
                              {"Location": where, "Set-Cookie": oidc.cookie_header("", 0)})
        except OIDCError as exc:
            return self._send(403, f"login failed: {exc}\n".encode(), "text/plain; charset=utf-8")
        except (requests.RequestException, ValueError, KeyError):   # provider down or garbage
            return self._send(502, b"login failed: the identity provider did not answer\n",
                              "text/plain; charset=utf-8")

    def _dispatch(self, method: str):
        url = urlsplit(self.path)
        path, qs = url.path, parse_qs(url.query)
        try:
            if method == "POST":
                self._read_body()
            if method == "GET" and path in ("/auth/login", "/auth/callback", "/auth/logout"):
                return self._auth_route(path, qs)
            if method == "GET" and path in STATIC_FILES:
                return self._static(path, qs)
            if method == "GET" and path == "/healthz":
                return self._json(200, {"ok": True, "ready": bool(self.app.collector.summary.get("ready"))})
            if method == "GET" and path == "/metrics":
                return self._metrics()
            if not path.startswith("/api/"):
                raise ApiError(404, "not found")
            if method == "POST":
                self._check_post()
            if path == "/api/login" and method == "POST":
                return self._login()
            if path == "/api/login-info" and method == "GET":
                return self._json(200, {"sso": self._sso_on(),
                                        "sso_url": "/auth/login" if self._sso_on() else None})
            if not (self._oidc_user() or self._token_ok(self._token())):
                raise ApiError(401, "access token required")
            return self._api(method, path, qs)
        except ApiError as exc:
            self._json(exc.status, {"error": exc.message})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            log.exception("request failed")
            self._json(500, {"error": f"{exc.__class__.__name__}: {exc}"})

    def _static(self, path: str, qs: dict):
        name, ctype = STATIC_FILES[path]
        token = (qs.get("token") or [None])[0]
        if (path in ("/", "/index.html") and self._oidc() is not None and not token
                and "local" not in qs and not self._signed_in()):
            return self._send(302, b"", "text/plain", {"Location": "/auth/login"})
        if path == "/" and token:
            # Trade the token in the URL for a cookie and drop it from the address bar.
            self._web_token_login(token)
            return self._send(303, b"", "text/plain", {"Location": "/", "Set-Cookie": self._cookie_header(token)})
        file = STATIC_DIR / name
        if not file.is_file():
            raise ApiError(404, "web UI not built (run `make web`)")
        self._send(200, file.read_bytes(), ctype)

    def _metrics(self):
        want = self.app.metrics_token
        if want:
            got = self.headers.get("Authorization", "")[7:].strip()
            if not (got and hmac.compare_digest(got.encode(), want.encode())):
                raise ApiError(401, "metrics token required")
        self._send(200, render(self.app.collector).encode(), CONTENT_TYPE)

    def _login(self):
        token = str(self._body().get("token") or "").strip()
        self._web_token_login(token)
        self._json(200, {"ok": True}, {"Set-Cookie": self._cookie_header(token)})

    def _api(self, method: str, path: str, qs: dict):
        a = self.app
        if method == "GET" and path == "/api/status":
            return self._json(200, a.status())
        if method == "GET" and path == "/api/summary":
            return self._json(200, a.summary())
        if method == "GET" and path.startswith("/api/apps/"):
            return self._json(200, a.app_detail(unquote(path[len("/api/apps/"):])))
        if method == "GET" and path.startswith("/api/base/"):
            return self._json(200, a.base_detail(unquote(path[len("/api/base/"):])))
        if method == "GET" and path == "/api/advice":
            kind, target = (qs.get("kind") or [""])[0], (qs.get("target") or [""])[0]
            return self._json(200, {"advice": a.store.latest_advice(kind, target)})
        if method == "POST" and path == "/api/scan":
            return self._json(202, a.rescan())
        if method == "POST" and path == "/api/advise":
            body = self._body()
            kind, target = str(body.get("kind") or ""), str(body.get("target") or "")
            model = str(body.get("model") or "").strip() or None
            if model and not MODEL_RE.match(model):
                raise ApiError(400, "invalid model name")
            try:
                id_ = a.advisor.submit(kind, target, model)
            except ValueError as exc:
                raise ApiError(400, str(exc)) from None
            except KeyError:
                raise ApiError(404, f"unknown {kind} {target}") from None
            return self._json(202, {"id": id_})
        raise ApiError(404, "not found")


def make_server(app: WebApp, bind: str = "127.0.0.1", port: int = 8080, verbose: bool = False) -> _Server:
    return _Server((bind, port), app, verbose)


def serve(cfg, collector, bind: str = "127.0.0.1", port: int = 8080, token: str | None = None,
          no_auth: bool = False, open_browser: bool = False, verbose: bool = False) -> int:
    if no_auth and not is_loopback(bind):
        print("error: --no-auth is only allowed when binding to localhost", file=sys.stderr)
        return 2
    if not no_auth:
        token = token or os.environ.get("VULNBOARD_WEB_TOKEN") or secrets.token_urlsafe(24)
        if token.strip().lower() in PLACEHOLDER_TOKENS:
            print(f"error: the access token is still the example value '{token}'; set your own "
                  "(e.g. openssl rand -hex 24)", file=sys.stderr)
            return 2
    app = WebApp(cfg, collector, None if no_auth else token, os.environ.get("VULNBOARD_METRICS_TOKEN") or None)
    try:
        try:
            app.oidc = OIDC.from_env("VULNBOARD", "vulnboard_session")
        except (OIDCError, OSError) as exc:
            print(f"error: single sign-on: {exc}", file=sys.stderr)
            return 2
        if app.oidc:
            print(f"single sign-on: {app.oidc.issuer} (login at {app.oidc.public_url}/auth/login)")
        srv = make_server(app, bind, port, verbose)
    except OSError as exc:
        print(f"error: cannot listen on {bind}:{port}: {exc}", file=sys.stderr)
        return 2
    in_container = os.environ.get("VULNBOARD_CONTAINER") == "1"
    shown = "localhost" if bind in ("127.0.0.1", "::1", "localhost") else bind
    if bind in ("0.0.0.0", "::"):
        shown = "localhost" if in_container else "<this-host>"
    url = f"http://{f'[{shown}]' if ':' in shown else shown}:{srv.server_address[1]}/"
    if token and not no_auth:
        url += "?token=" + quote(token)
    print(f"vulnboard {__version__} ({cfg.source})", file=sys.stderr)
    print(f"  open: {url}", file=sys.stderr)
    print(f"  metrics: http://{shown}:{srv.server_address[1]}/metrics", file=sys.stderr)
    print(f"  ollama: {cfg.ollama_host} ({cfg.model})", file=sys.stderr)
    if not is_loopback(bind) and not in_container:
        print("  warning: listening on a non-local address over plain HTTP; put it behind "
              "a TLS reverse proxy (Route, Ingress, Traefik)", file=sys.stderr)
    if open_browser:
        import webbrowser
        webbrowser.open(url.replace("<this-host>", "localhost"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.stop.set()
        srv.server_close()
    return 0
