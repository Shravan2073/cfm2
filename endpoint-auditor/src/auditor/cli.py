"""Local UI entry point and I/O boundary for the implemented matching engine.

The user's UI request adds presentation without advancing the core phase gates.
Policy decisions and baseline scores are explicitly labeled fixture references.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import date
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from auditor.models import FixtureInputs
from auditor.vulnmatch import match


def read_json(path: Path) -> Any:
    with path.open("rb") as stream:
        raw = stream.read(50 * 1024 * 1024 + 1)
    if len(raw) > 50 * 1024 * 1024:
        raise ValueError(f"{path.name} exceeds the 50 MB limit")
    return json.loads(raw)


def payload(inputs: FixtureInputs, as_of: str, reference: dict[str, Any] | None = None,
            input_hashes: dict[str, str] | None = None) -> dict[str, Any]:
    result = match(inputs.inventory, inputs.advisories)
    return {
        "tool_version": "0.1.0",
        "as_of": as_of,
        "source": "reference" if reference is not None else "imported",
        "inputs": inputs.model_dump(mode="json"),
        "input_hashes": {} if input_hashes is None else input_hashes,
        "findings": [row.model_dump(mode="json") for row in result.findings],
        "proposals": [row.model_dump(mode="json") for row in result.proposals],
        "unknown_versions": [row.model_dump(mode="json") for row in result.unknown_versions],
        "input_errors": [row.model_dump(mode="json") for row in result.input_errors],
        "reference": reference,
        "capabilities": {
            "matching": "implemented; Hypothesis gate pending",
            "policy": "reference expectations only; engine not implemented",
            "baseline": "reference expectations only; engine not implemented",
            "scheduler": "patch proposals only; optimization not implemented",
        },
    }


def create_handler(initial: dict[str, Any], as_of: str) -> type[BaseHTTPRequestHandler]:
    assets = Path(__file__).resolve().parent / "web"

    class Handler(BaseHTTPRequestHandler):
        server_version = "EndpointAuditor"

        def log_message(self, format: str, *args: Any) -> None:
            # No attacker-controlled path or JSON field is written to the terminal.
            return

        def respond(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self'; style-src 'self'; "
                             "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
                             "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def json_response(self, status: int, value: object) -> None:
            body = (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode()
            self.respond(status, body, "application/json; charset=utf-8")

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/api/data":
                self.json_response(200, initial)
                return
            routes = {"/": ("index.html", "text/html"),
                      "/favicon.svg": ("favicon.svg", "image/svg+xml"),
                      "/styles.css": ("styles.css", "text/css"),
                      "/app.js": ("app.js", "text/javascript")}
            if path not in routes:
                self.json_response(404, {"input_errors": [{"message": "Route not found"}]})
                return
            filename, content_type = routes[path]
            self.respond(200, (assets / filename).read_bytes(), content_type + "; charset=utf-8")

        def do_POST(self) -> None:
            if self.path != "/api/match":
                self.json_response(404, {"input_errors": [{"message": "Route not found"}]})
                return
            # A23: local JSON-only endpoint; no cross-origin state or audited path I/O.
            if self.headers.get("Content-Type", "").split(";", 1)[0] != "application/json":
                self.json_response(415, {"input_errors": [{"message": "Use application/json"}]})
                return
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if origin is not None and origin not in (f"http://{host}", f"https://{host}"):
                self.json_response(403, {"input_errors": [{"message": "Cross-origin request denied"}]})
                return
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if not 0 <= length <= 50 * 1024 * 1024:
                    self.json_response(413, {"input_errors": [{"message": "50 MB request limit"}]})
                    return
                raw = self.rfile.read(length)
                inputs = FixtureInputs.model_validate_json(raw)
                self.json_response(200, payload(inputs, as_of, input_hashes={
                    "uploaded_bundle": hashlib.sha256(raw).hexdigest()}))
            except ValidationError as error:
                self.json_response(422, {"input_errors": error.errors(
                    include_input=False, include_context=False, include_url=False)})
            except (ValueError, UnicodeError, RecursionError) as error:
                self.json_response(422, {"input_errors": [{"message": str(error)[:4096]}]})
            except Exception:
                self.json_response(500, {"input_errors": [{"message": "Internal matching error"}]})

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="Endpoint Compliance Auditor local UI")
    commands = parser.add_subparsers(dest="command", required=True)
    ui = commands.add_parser("ui", help="Open the local audit workspace")
    ui.add_argument("--as-of", required=True, type=date.fromisoformat)
    ui.add_argument("--data-dir", type=Path, default=Path("tests/data"))
    ui.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        names = ("inventory", "assets", "approved", "advisories", "checklist", "schedule", "controls")
        inputs = FixtureInputs.model_validate({name: read_json(args.data_dir / f"{name}.json")
                                              for name in names})
        reference = None
        if (args.data_dir / "cases.yaml").is_file():
            reference = {"decisions": read_json(args.data_dir / "expected/decisions.json"),
                         "compliance": read_json(args.data_dir / "expected/compliance.json")}
        initial = payload(inputs, args.as_of.isoformat(), reference)
        server = HTTPServer(("127.0.0.1", args.port), create_handler(initial, args.as_of.isoformat()))
        server.timeout = 1
        print(f"Endpoint Auditor: http://127.0.0.1:{args.port}", flush=True)
        print("Local workspace. Ctrl+C to stop. No inventory path is accessed.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    except (OSError, ValueError, ValidationError) as error:
        print(f"Input error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
