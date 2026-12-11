"""Local browser application for the IOC Enrichment Engine."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from engine_service import ROOT, MAX_INDICATORS, analyze_indicators, load_config, provider_status


STATIC_FILES = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
                "/app.js": ("app.js", "text/javascript")}
MAX_BODY = 1024 * 1024


class WebHandler(BaseHTTPRequestHandler):
    server_version = "IOCEngineLocal/1.0"

    def respond(self, status, body, content_type="application/json"):
        if content_type == "application/json":
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def local_request(self):
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if self.headers.get("Host", "") not in hosts:
            self.respond(403, {"error": "This application is available on localhost only."})
            return False
        origin = self.headers.get("Origin")
        if origin and origin not in {f"http://{host}" for host in hosts}:
            self.respond(403, {"error": "Use the local application to make requests."})
            return False
        return True

    def do_GET(self):
        if not self.local_request():
            return
        path = urlsplit(self.path).path
        if path == "/api/health":
            self.respond(200, {"status": "ok", "app": "ioc-enrichment-engine"})
        elif path == "/api/status":
            try:
                self.respond(200, {"app": "ioc-enrichment-engine", "providers": provider_status(load_config()),
                                   "max_indicators": MAX_INDICATORS})
            except ValueError as exc:
                self.respond(400, {"error": str(exc)})
        elif path == "/api/examples":
            self.respond(200, json.loads((ROOT / "examples" / "iocs.json").read_text(encoding="utf-8")))
        elif path in STATIC_FILES:
            name, mime = STATIC_FILES[path]
            self.respond(200, (ROOT / "web" / name).read_bytes(), mime)
        else:
            self.respond(404, {"error": "Not found."})

    def do_POST(self):
        if not self.local_request():
            return
        if urlsplit(self.path).path != "/api/analyze":
            self.respond(404, {"error": "Not found."})
            return
        if self.headers.get_content_type() != "application/json":
            self.respond(415, {"error": "Send application/json input."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size <= 0 or size > MAX_BODY:
                self.respond(413, {"error": "Send a JSON request between 1 byte and 1 MB."})
                return
            payload = json.loads(self.rfile.read(size).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("The request must be a JSON object.")
            if "indicators" in payload and not isinstance(payload["indicators"], list):
                raise ValueError("The indicators field must be an array of strings.")
            if "text" in payload and not isinstance(payload["text"], str):
                raise ValueError("The text field must be a string.")
            report = analyze_indicators(payload.get("indicators", payload.get("text", "")), payload.get("providers", []))
            self.respond(200, report)
        except (ValueError, UnicodeDecodeError) as exc:
            self.respond(400, {"error": str(exc)})
        except Exception:
            self.respond(500, {"error": "Analysis could not complete. Check the local configuration and try again."})


def main():
    parser = argparse.ArgumentParser(description="Run the IOC Enrichment Engine in your local browser.")
    parser.add_argument("--port", type=int, default=8002)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), WebHandler)
    print(f"IOC Enrichment Engine is running at http://localhost:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
