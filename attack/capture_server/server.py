#!/usr/bin/env python3
"""
Capture server – listens on port 9999 and logs every POST /capture request.
Logs are appended to /logs/captures.log in JSONL format.
"""
import json
import os
import pathlib
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


LOG_PATH = pathlib.Path(os.environ.get("LOG_PATH", "/logs/captures.log"))
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)


class CaptureHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # suppress default stderr noise
        pass

    def do_POST(self):
        if self.path != "/capture":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw.decode(errors="replace")}

        record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "remote_addr": self.client_address[0],
            "body": body,
        }
        with LOG_PATH.open("a") as fh:
            fh.write(json.dumps(record) + "\n")
            fh.flush()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "captured"}')

    def do_GET(self):
        """Health-check endpoint."""
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 9999))
    server = HTTPServer(("0.0.0.0", port), CaptureHandler)
    print(f"Capture server listening on 0.0.0.0:{port}", flush=True)
    print(f"Logging to {LOG_PATH}", flush=True)
    server.serve_forever()
