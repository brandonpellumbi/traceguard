import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from traceguard.analyzer import analyze_log

ROOT = Path(__file__).parent
PUBLIC = ROOT / "public"
SAMPLE = ROOT / "samples" / "access.log"


class TraceGuardHandler(SimpleHTTPRequestHandler):
    def translate_path(self, path):
        parsed = urlparse(path)
        relative = parsed.path.lstrip("/") or "index.html"
        return str(PUBLIC / relative)

    def _send_json(self, payload, status=200):
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        if urlparse(self.path).path == "/api/sample":
            self._send_json({"logText": SAMPLE.read_text(encoding="utf-8")})
            return
        return super().do_GET()

    def do_POST(self):
        if urlparse(self.path).path != "/api/analyze":
            self._send_json({"error": "not found"}, status=404)
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            log_text = body.get("logText", "")
            self._send_json(analyze_log(log_text))
        except Exception as exc:
            self._send_json({"error": str(exc)}, status=400)


def main():
    preferred_port = 4181
    for port in range(preferred_port, preferred_port + 20):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), TraceGuardHandler)
            break
        except OSError as exc:
            if exc.errno in (48, 98):
                continue
            raise
    else:
        raise OSError(f"No open port found from {preferred_port} to {preferred_port + 19}")

    print(f"TraceGuard running at http://127.0.0.1:{port}")
    print("Press Ctrl+C to stop.")
    server.serve_forever()


if __name__ == "__main__":
    main()
