import json
import os
import time
from mitmproxy import http

OUT = os.path.join(os.path.dirname(__file__), "ima_capture.jsonl")
KEYWORDS = ("knowledge", "wiki", "media", "folder", "file", "download", "space", "bookmark")


def request(flow: http.HTTPFlow):
    if "ima.qq.com/cgi-bin/" not in flow.request.pretty_url:
        return
    record = {
        "time": time.time(), "phase": "request", "method": flow.request.method,
        "url": flow.request.pretty_url,
        "request_body": flow.request.get_text(strict=False)[:200_000] if flow.request.method in ("POST", "PUT") else None,
        "request_headers": dict(flow.request.headers),
    }
    with open(OUT, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def response(flow: http.HTTPFlow):
    host = flow.request.pretty_host.lower()
    path = flow.request.path.lower()
    relevant = True
    if not relevant:
        return
    content_type = flow.response.headers.get("content-type", "")
    body = None
    if any(k in path for k in KEYWORDS) and ("json" in content_type or len(flow.response.raw_content or b"") < 2_000_000):
        try:
            body = flow.response.get_text(strict=False)
            if len(body) > 2_000_000:
                body = body[:2_000_000]
        except Exception:
            body = None
    record = {
        "time": time.time(),
        "method": flow.request.method,
        "url": flow.request.pretty_url,
        "status": flow.response.status_code,
        "content_type": content_type,
        "request_body": flow.request.get_text(strict=False)[:200_000] if flow.request.method in ("POST", "PUT") else None,
        "request_headers": dict(flow.request.headers),
        "response_body": body,
    }
    with open(OUT, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
