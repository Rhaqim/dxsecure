"""
docker/mitmproxy/addon.py — mitmproxy addon for DXSecure

Logs every HTTP and HTTPS request made by the sandboxed app to
/logs/http_traffic.json as structured, sanitised JSON entries.

Captured per request:
  - timestamp
  - method, URL, HTTP version
  - request headers (redacted secrets)
  - request body (truncated at 4 KB)
  - response status, headers
  - response body (truncated at 4 KB)
"""

import json
import os
import re
import time
from mitmproxy import http

LOG_PATH = "/logs/http_traffic.json"
MAX_BODY  = 4096  # bytes

# Headers to redact values from (avoid logging credentials)
SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "proxy-authorization",
}

# Simple pattern to detect common secret shapes in bodies/headers
SECRET_PATTERN = re.compile(
    r'(password|passwd|secret|token|api[_-]?key|private[_-]?key)\s*[:=]\s*\S+',
    re.IGNORECASE,
)


def _redact_headers(headers: dict) -> dict:
    out = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADERS:
            out[k] = "[REDACTED]"
        else:
            out[k] = v
    return out


def _safe_body(content: bytes | None) -> str:
    if not content:
        return ""
    truncated = content[:MAX_BODY]
    try:
        text = truncated.decode("utf-8", errors="replace")
    except Exception:
        text = repr(truncated)
    # Redact obvious secrets from body
    text = SECRET_PATTERN.sub(r'\1=[REDACTED]', text)
    return text


def _append(entry: dict) -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, "a") as fh:
        fh.write(json.dumps(entry) + "\n")


class DXSecureAddon:
    def response(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        res = flow.response

        entry = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "request": {
                "method":  req.method,
                "url":     req.pretty_url,
                "host":    req.pretty_host,
                "port":    req.port,
                "scheme":  req.scheme,
                "path":    req.path,
                "headers": _redact_headers(dict(req.headers)),
                "body":    _safe_body(req.content),
            },
            "response": {
                "status_code": res.status_code if res else None,
                "headers":     _redact_headers(dict(res.headers)) if res else {},
                "body":        _safe_body(res.content) if res else "",
            },
        }
        _append(entry)


addons = [DXSecureAddon()]
