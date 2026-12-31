#!/usr/bin/env python3
"""Zero-dependency HTTP proxy & CLI for outbound enterprise LLM PII/secret redaction."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
from pathlib import Path

from guardrail.redactor import sanitize_prompt, summarize_audit


class GuardrailHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/v1/sanitize":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error":"invalid_json"}')
            return

        text = str(payload.get("prompt", ""))
        res = sanitize_prompt(text)
        status = 422 if res.blocked else 200
        out = {
            "sanitized_prompt": res.sanitized_text,
            "audit": summarize_audit(res),
        }
        raw = json.dumps(out, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> int:
    parser = argparse.ArgumentParser(description="Enterprise LLM PII & Secret Redaction Guardrail CLI / Proxy.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="Sanitize a prompt file and print JSON audit summary")
    p_check.add_argument("--input", required=True, type=Path)

    p_serve = sub.add_parser("serve", help="Start local HTTP sanitization gateway")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8090)

    args = parser.parse_args()
    if args.cmd == "check":
        res = sanitize_prompt(args.input.read_text(encoding="utf-8"))
        print(json.dumps({"sanitized_prompt": res.sanitized_text, "audit": summarize_audit(res)}, indent=2))
        return 2 if res.blocked else 0

    server = ThreadingHTTPServer((args.host, args.port), GuardrailHandler)
    print(f"llm-guardrail-proxy listening on http://{args.host}:{args.port}/v1/sanitize")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
