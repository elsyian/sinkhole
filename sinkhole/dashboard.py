"""A tiny web dashboard and JSON API on top of :mod:`http.server`.

Endpoints::

    GET  /                       the dashboard (one self-contained HTML page)
    GET  /api/summary?minutes=60 counters, per-minute series, top lists, alerts
    GET  /api/queries?limit=50   most recent queries
    GET  /api/alerts?limit=20    most recent alerts
    GET  /api/status             lists loaded, cache stats, uptime
    GET  /api/check?domain=x     explain a decision (same as `sinkhole check`)
    GET  /metrics                totals in the Prometheus text format
    POST /api/allow  {"domain": "x", "remove": false}
    POST /api/block  {"domain": "x", "remove": false}

Security model (the dashboard can change what the whole network resolves):

* **CSRF.** POSTs must be ``application/json`` and carry an ``X-Sinkhole: 1``
  header. Browsers will not send either cross-origin without a CORS preflight,
  which this server never approves. An ``Origin`` header, when present, must
  match the ``Host`` the request was sent to.
* **DNS rebinding.** A malicious site can point its own hostname at your Pi
  and become "same-origin". Requests are therefore only served when the
  ``Host`` header is an IP literal, ``localhost``, or a name listed in
  ``[dashboard] allowed_hosts``.
* **Authentication.** If ``admin_token`` is set, every ``/api/`` request
  (reads included: the query log is sensitive) must send it in
  ``X-Sinkhole-Token``. ``/metrics`` needs it too, and also accepts
  ``Authorization: Bearer``, which is what Prometheus can send. The page itself holds no data and loads without it;
  open ``/?token=...`` once and the page keeps the token in session storage.
* **XSS.** All data is inserted with ``textContent``, and a strict
  Content-Security-Policy with a per-response nonce allows only the page's
  own script and styles.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import secrets
import socket
import threading
from collections.abc import Sequence
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import metrics
from .blocklist import ALLOW, BLOCK
from .policy import ANY_CLIENT
from .querylog import QueryLog
from .resolver import Sinkhole

log = logging.getLogger(__name__)

MAX_BODY = 4096

CSP = (
    "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
    "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sinkhole</title>
<style nonce="__NONCE__">
  :root { --bg:#0f1418; --panel:#171e24; --line:#25303a; --text:#d7e0e8; --muted:#7f8e9b;
          --accent:#4fb3a9; --block:#e0685a; --warn:#e3b341; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; background:var(--bg); color:var(--text); }
  header { display:flex; align-items:baseline; gap:14px; padding:18px 24px; border-bottom:1px solid var(--line); }
  header h1 { margin:0; font-size:20px; letter-spacing:.5px; }
  header h1 span { color:var(--accent); }
  header .meta { color:var(--muted); font-size:12px; }
  main { padding:20px 24px; display:grid; gap:16px; grid-template-columns:repeat(12, 1fr); }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:14px 16px; }
  .stat { grid-column:span 3; }
  .stat .v { font-size:28px; font-weight:600; font-variant-numeric:tabular-nums; }
  .stat .l { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.6px; }
  .wide { grid-column:span 12; } .half { grid-column:span 6; } .third { grid-column:span 4; }
  h2 { margin:0 0 10px; font-size:13px; color:var(--muted); text-transform:uppercase; letter-spacing:.6px; font-weight:600; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  td, th { padding:5px 6px; border-bottom:1px solid var(--line); text-align:left; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:340px; }
  th { color:var(--muted); font-weight:500; }
  td.n { text-align:right; font-variant-numeric:tabular-nums; }
  .blocked { color:var(--block); } .forwarded, .cached { color:var(--accent); } .failed { color:var(--warn); }
  .alert td { color:var(--warn); }
  svg { width:100%; height:120px; display:block; }
  form { display:flex; gap:8px; flex-wrap:wrap; }
  input { flex:1; min-width:200px; background:var(--bg); color:var(--text); border:1px solid var(--line); border-radius:6px; padding:8px 10px; }
  button { background:var(--line); color:var(--text); border:0; border-radius:6px; padding:8px 14px; cursor:pointer; }
  button.allow { background:#1f4d47; } button.block { background:#5a2620; }
  #msg { margin-top:8px; color:var(--muted); font-size:13px; min-height:1.2em; }
  .empty { color:var(--muted); font-style:italic; }
  @media (max-width: 900px) { .stat { grid-column:span 6; } .half, .third { grid-column:span 12; } }
</style>
</head>
<body>
<header><h1><span>&#9679;</span> sinkhole</h1><div class="meta" id="meta">loading...</div></header>
<main>
  <div class="card stat"><div class="l">Queries (60 min)</div><div class="v" id="s-total">-</div></div>
  <div class="card stat"><div class="l">Blocked</div><div class="v" id="s-pct">-</div></div>
  <div class="card stat"><div class="l">Queries / min</div><div class="v" id="s-qpm">-</div></div>
  <div class="card stat"><div class="l">Cache hit rate</div><div class="v" id="s-cache">-</div></div>

  <div class="card wide"><h2>Queries per minute <span class="blocked">(blocked in red)</span></h2><svg id="chart" preserveAspectRatio="none"></svg></div>

  <div class="card third"><h2>Top blocked</h2><table id="t-blocked"></table></div>
  <div class="card third"><h2>Top clients</h2><table id="t-clients"></table></div>
  <div class="card third"><h2>Recent alerts</h2><table id="t-alerts"></table></div>

  <div class="card half"><h2>Allow / block a domain</h2>
    <form id="f">
      <input id="domain" placeholder="ads.example.com" autocomplete="off">
      <button type="button" id="b-check">Check</button>
      <button type="button" class="allow" id="b-allow">Allow</button>
      <button type="button" class="block" id="b-block">Block</button>
    </form>
    <div id="msg"></div>
  </div>
  <div class="card half"><h2>Live query log</h2><table id="t-log"></table></div>
</main>
<script nonce="__NONCE__">
"use strict";
const $ = (id) => document.getElementById(id);
// Take ?token=... from the URL once, keep it for this tab only, and scrub it
// from the address bar so it does not end up in history or screenshots.
const urlToken = new URLSearchParams(location.search).get("token");
if (urlToken) { sessionStorage.setItem("sinkhole-token", urlToken); history.replaceState(null, "", location.pathname); }
const token = sessionStorage.getItem("sinkhole-token") || "";
function api(path, opts) {
  const o = opts || {};
  o.headers = Object.assign({ "X-Sinkhole-Token": token }, o.headers || {});
  return fetch(path, o).then((r) => {
    if (r.status === 401) throw new Error("admin token required: open /?token=...");
    return r.json();
  });
}

function row(cells, cls) {
  const tr = document.createElement("tr");
  if (cls) tr.className = cls;
  for (const c of cells) {
    const td = document.createElement("td");
    if (typeof c === "number") td.className = "n";
    if (c && typeof c === "object") { td.textContent = c.text; td.className = c.cls || ""; td.title = c.title || ""; }
    else td.textContent = c;
    tr.appendChild(td);
  }
  return tr;
}
function fill(id, rows, empty) {
  const t = $(id); t.replaceChildren();
  if (!rows.length) { const tr = row([empty]); tr.firstChild.className = "empty"; t.appendChild(tr); return; }
  rows.forEach((r) => t.appendChild(r));
}
function ago(ts) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  return s < 60 ? s + "s" : s < 3600 ? Math.round(s / 60) + "m" : Math.round(s / 3600) + "h";
}
function chart(series) {
  const svg = $("chart"), w = 600, h = 120, n = series.length || 1;
  const max = Math.max(1, ...series.map((p) => p.total));
  const bw = w / n;
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  let out = "";
  series.forEach((p, i) => {
    const th = (p.total / max) * (h - 4), bh = (p.blocked / max) * (h - 4);
    out += `<rect x="${i * bw + 0.5}" y="${h - th}" width="${Math.max(bw - 1, 1)}" height="${th}" fill="#4fb3a9" opacity=".55"/>`;
    out += `<rect x="${i * bw + 0.5}" y="${h - bh}" width="${Math.max(bw - 1, 1)}" height="${bh}" fill="#e0685a"/>`;
  });
  svg.innerHTML = out; // numbers only, no user data
}
async function refresh() {
  try {
    const [sum, status, q] = await Promise.all([
      api("/api/summary?minutes=60"),
      api("/api/status"),
      api("/api/queries?limit=25"),
    ]);
    $("s-total").textContent = sum.total.toLocaleString();
    $("s-pct").textContent = sum.blocked_pct + "%";
    $("s-qpm").textContent = sum.qpm_avg;
    $("s-cache").textContent = Math.round(status.cache.hit_rate * 100) + "%";
    $("meta").textContent = `${status.block_rules.toLocaleString()} block rules · ${status.allow_rules} allow · mode ${status.block_mode} · up ${Math.round(status.uptime_s / 60)} min`;
    chart(sum.series);
    fill("t-blocked", sum.top_blocked.map((r) => row([r.qname, r.n])), "nothing blocked yet");
    fill("t-clients", sum.top_clients.map((r) => row([r.client, r.n, { text: (r.blocked || 0) + " blk", cls: "blocked" }])), "no clients yet");
    fill("t-alerts", sum.alerts.map((a) => row([ago(a.ts), a.client, { text: a.qname, title: a.detail }], "alert")), "no alerts - good");
    fill("t-log", q.map((r) => row([ago(r.ts), r.client, { text: r.qname, title: r.reason || "" }, r.qtype, { text: r.action, cls: r.action }])), "no queries yet");
  } catch (e) { $("meta").textContent = e.message.startsWith("admin token") ? e.message : "dashboard API unreachable"; }
}
async function check() {
  const d = $("domain").value.trim(); if (!d) return;
  const r = await api("/api/check?domain=" + encodeURIComponent(d)).catch((e) => ({ error: e.message }));
  $("msg").textContent = r.error ? r.error : `${r.domain}: ${r.blocked ? "BLOCKED" : "allowed"} - ${r.reason}`;
}
async function edit(kind) {
  const d = $("domain").value.trim(); if (!d) return;
  const r = await api("/api/" + kind, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Sinkhole": "1" },
    body: JSON.stringify({ domain: d }),
  }).catch((e) => ({ error: e.message }));
  $("msg").textContent = r.error ? "Error: " + r.error : `${r.domain} ${kind === "allow" ? "allowed" : "blocked"}${r.changed ? "" : " (already listed)"}`;
  refresh();
}
$("f").addEventListener("submit", (e) => { e.preventDefault(); check(); });
$("b-check").addEventListener("click", check);
$("b-allow").addEventListener("click", () => edit("allow"));
$("b-block").addEventListener("click", () => edit("block"));
refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>
"""


def split_host(host_header: str) -> str:
    """``"[::1]:8053"`` -> ``"::1"``; ``"Pi.local:8053"`` -> ``"pi.local"``."""
    host = host_header.strip().lower()
    if host.startswith("["):
        return host[1 : host.find("]")] if "]" in host else ""
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.rstrip(".")


def same_origin(origin: str, host_header: str) -> bool:
    """Whether a browser ``Origin`` header names the host the request was sent to."""
    parsed = urlparse(origin.strip().lower())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return parsed.netloc == host_header.strip().lower()


class _Handler(BaseHTTPRequestHandler):
    server: DashboardServer
    server_version = "sinkhole-dashboard"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:  # route access logs to logging
        log.debug("dashboard %s - " + fmt, self.client_address[0], *args)

    def _send(self, status: int, body: bytes, content_type: str, csp: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy", csp or "default-src 'none'; frame-ancestors 'none'"
        )
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload: Any, status: int = 200) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

    def _int_param(self, params: dict[str, Any], name: str, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(hi, int(params.get(name, [default])[0])))
        except ValueError:
            return default

    def _host_ok(self) -> bool:
        """Defeat DNS rebinding: only answer for IP literals, localhost or allowed names."""
        host = split_host(self.headers.get("Host", ""))
        if not host:
            return False
        if host == "localhost" or host in self.server.allowed_hosts:
            return True
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return False
        return True

    def _token_ok(self) -> bool:
        token = self.server.admin_token
        if not token:
            return True
        offered = self.headers.get("X-Sinkhole-Token", "")
        return hmac.compare_digest(offered.encode("utf-8"), token.encode("utf-8"))

    def _bearer_ok(self) -> bool:
        scheme, _, offered = self.headers.get("Authorization", "").partition(" ")
        token = self.server.admin_token
        return scheme.lower() == "bearer" and hmac.compare_digest(
            offered.strip().encode("utf-8"), token.encode("utf-8")
        )

    def _guard(self, path: str) -> bool:
        """Common checks for every request. Sends the error and returns False on failure."""
        if not self._host_ok():
            self._json({"error": "unexpected Host header"}, HTTPStatus.MISDIRECTED_REQUEST)
            return False
        allowed = self._token_ok() or (path == "/metrics" and self._bearer_ok())
        if (path.startswith("/api/") or path == "/metrics") and not allowed:
            self._json({"error": "bad or missing admin token"}, HTTPStatus.UNAUTHORIZED)
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        url = urlparse(self.path)
        if not self._guard(url.path):
            return
        params = parse_qs(url.query)
        sinkhole, qlog = self.server.sinkhole, self.server.querylog
        if url.path == "/":
            nonce = secrets.token_urlsafe(16)
            page = PAGE.replace("__NONCE__", nonce).encode("utf-8")
            self._send(200, page, "text/html; charset=utf-8", CSP.format(nonce=nonce))
        elif url.path == "/metrics":
            body = metrics.render(sinkhole).encode("utf-8")
            self._send(200, body, metrics.CONTENT_TYPE)
        elif url.path == "/api/summary":
            minutes = self._int_param(params, "minutes", 60, 1, 24 * 60)
            self._json(qlog.summary(minutes) if qlog else {})
        elif url.path == "/api/queries":
            self._json(
                qlog.recent_queries(self._int_param(params, "limit", 50, 1, 500)) if qlog else []
            )
        elif url.path == "/api/alerts":
            self._json(
                qlog.recent_alerts(self._int_param(params, "limit", 20, 1, 500)) if qlog else []
            )
        elif url.path == "/api/status":
            self._json(sinkhole.status())
        elif url.path == "/api/check":
            domain = params.get("domain", [""])[0]
            client = params.get("client", [ANY_CLIENT])[0]
            if not domain:
                self._json({"error": "domain parameter required"}, 400)
            else:
                self._json(sinkhole.explain(domain, client))
        else:
            self._json({"error": "not found"}, 404)

    def _read_body(self) -> tuple[dict[str, Any] | None, str | None]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, "bad Content-Length"
        if length <= 0 or length > MAX_BODY:
            self.close_connection = True
            return None, "body missing or too large"
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, "body must be JSON"
        if not isinstance(data, dict):
            return None, "expected a JSON object"
        return data, None

    def do_POST(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        # Read (bounded) body first: replying before consuming it makes some
        # TCP stacks reset the connection instead of delivering the error.
        data, err = self._read_body()
        if not self._guard(url.path):
            return
        if url.path not in ("/api/allow", "/api/block"):
            self._json({"error": "not found"}, 404)
            return
        # CSRF: a custom header and a JSON content type both force a CORS
        # preflight, which we never grant; and a cross-site Origin is refused.
        if self.headers.get("X-Sinkhole") != "1":
            self._json({"error": "missing X-Sinkhole header"}, HTTPStatus.FORBIDDEN)
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._json({"error": "Content-Type must be application/json"}, HTTPStatus.FORBIDDEN)
            return
        origin = self.headers.get("Origin")
        if origin is not None and not same_origin(origin, self.headers.get("Host", "")):
            self._json({"error": "cross-origin request refused"}, HTTPStatus.FORBIDDEN)
            return
        if err or data is None:
            self._json({"error": err}, 400)
            return
        remove = str(data.get("remove", "")).lower() in ("1", "true", "yes")
        kind = ALLOW if url.path.endswith("allow") else BLOCK
        try:
            changed, domain = self.server.sinkhole.set_domain(
                str(data.get("domain", "")), kind, remove
            )
        except ValueError as exc:
            self._json({"error": str(exc)}, 400)
            return
        log.info(
            "dashboard: %s %s %s (from %s)",
            "un" + kind if remove else kind,
            domain,
            "changed" if changed else "unchanged",
            self.client_address[0],
        )
        self._json(
            {"ok": True, "domain": domain, "changed": changed, "action": kind, "removed": remove}
        )


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        sinkhole: Sinkhole,
        querylog: QueryLog | None,
        admin_token: str = "",
        allowed_hosts: Sequence[str] = (),
    ):
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self.sinkhole = sinkhole
        self.querylog = querylog
        self.admin_token = admin_token
        self.allowed_hosts = frozenset(h.strip().lower().rstrip(".") for h in allowed_hosts)
        super().__init__(address, _Handler)
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self.serve_forever, kwargs={"poll_interval": 0.2}, name="dashboard", daemon=True
        )
        self._thread.start()
        log.info("dashboard on http://%s:%d/", *self.server_address[:2])

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
