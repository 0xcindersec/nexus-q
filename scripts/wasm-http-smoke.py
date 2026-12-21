#!/usr/bin/env python3
"""Smoke-check how the committed WASM package is served.

Serves ``site/playground/pkg`` on localhost with the Content-Security-Policy
declared in ``vercel.json`` and asserts that the ``.wasm`` file is delivered
byte-for-byte with the ``application/wasm`` MIME type required for
``WebAssembly.instantiateStreaming`` and that the declared CSP allows
WebAssembly compilation via ``'wasm-unsafe-eval'``.

This checks a local HTTP server in CI plus the configuration declared in
``vercel.json``. It does not verify the real Vercel deployment behaviour,
nor simulate production HTTPS, which remains a deployment property
(Web Crypto also requires a secure context in the browser).
"""

import hashlib
import http.server
import json
import mimetypes
import threading
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "site" / "playground" / "pkg"
WASM = PKG / "nexusq_wasm_bg.wasm"


def declared_csp() -> str:
    config = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    for rule in config.get("headers", []):
        for header in rule.get("headers", []):
            if header.get("key") == "Content-Security-Policy":
                return header["value"]
    raise SystemExit("no Content-Security-Policy declared in vercel.json")


def main() -> None:
    csp = declared_csp()
    if "'wasm-unsafe-eval'" not in csp:
        raise SystemExit("declared CSP does not allow WebAssembly compilation")

    mimetypes.add_type("application/wasm", ".wasm")

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(PKG), **kwargs)

        def end_headers(self):
            self.send_header("Content-Security-Policy", csp)
            super().end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/nexusq_wasm_bg.wasm"
        with urllib.request.urlopen(url, timeout=10) as response:
            body = response.read()
            content_type = response.headers.get_content_type()
            served_csp = response.headers.get("Content-Security-Policy", "")
    finally:
        server.shutdown()

    if content_type != "application/wasm":
        raise SystemExit(f"unexpected WASM MIME type: {content_type}")
    if "'wasm-unsafe-eval'" not in served_csp:
        raise SystemExit("served CSP does not allow WebAssembly compilation")
    if hashlib.sha256(body).digest() != hashlib.sha256(WASM.read_bytes()).digest():
        raise SystemExit("served WASM bytes differ from the committed package")

    print("wasm http smoke passed: application/wasm MIME, CSP wasm-unsafe-eval, bytes identical")
    print("note: localhost HTTP only; production HTTPS is a deployment property, not simulated")


if __name__ == "__main__":
    main()
