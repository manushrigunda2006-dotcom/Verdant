"""Vercel serverless entrypoint for VERDANT Privacy Governance Platform."""

import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler

# Ensure seed_app/ root is importable on Vercel
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

# Force writable /tmp runtime copy on serverless environments
if not os.environ.get("VERDANT_RUNTIME_DIR") and (os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV")):
    os.environ["VERDANT_RUNTIME_DIR"] = "/tmp/verdant_runtime"

from verdant.router import bootstrap_verdant, dispatch as verdant_dispatch

_INITIALIZED = False


def _ensure_bootstrapped() -> None:
    global _INITIALIZED
    if not _INITIALIZED:
        bootstrap_verdant()
        _INITIALIZED = True


def _restore_original_path(req_handler: BaseHTTPRequestHandler) -> None:
    """Restore the original request path when Vercel rewrites /(.*) -> /api/index.py."""
    parsed = urllib.parse.urlparse(req_handler.path)
    if parsed.path != "/api/index.py":
        return

    qs_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    orig_path = None
    kept_pairs = []
    for k, v in qs_pairs:
        if k == "__verdant_path" and orig_path is None:
            orig_path = v
        else:
            kept_pairs.append((k, v))

    if not orig_path:
        for hdr in ("x-vercel-original-path", "x-invoke-path", "x-matched-path"):
            val = req_handler.headers.get(hdr)
            if val and val != "/api/index.py":
                orig_path = val
                break

    if not orig_path:
        orig_path = "/"
    if not orig_path.startswith("/"):
        orig_path = "/" + orig_path

    # Avoid double leading slash
    while orig_path.startswith("//"):
        orig_path = orig_path[1:]

    new_query = urllib.parse.urlencode(kept_pairs)
    req_handler.path = f"{orig_path}?{new_query}" if new_query else orig_path


class handler(BaseHTTPRequestHandler):
    def _handle(self, method: str) -> None:
        _ensure_bootstrapped()
        _restore_original_path(self)
        verdant_dispatch(self, method)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_DELETE(self):
        self._handle("DELETE")

    def log_message(self, *args):
        pass
