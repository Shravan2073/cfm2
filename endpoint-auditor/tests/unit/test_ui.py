"""HTTP-level UI tests using a real loopback server and strict import validation."""

from __future__ import annotations

import copy
import http.client
import json
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path
from typing import Any

from auditor.cli import create_handler, payload
from auditor.models import FixtureInputs

ROOT = Path(__file__).resolve().parents[2]


class UITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.inputs: dict[str, Any] = {
            name: json.loads((ROOT / f"tests/data/{name}.json").read_text("utf-8"))
            for name in ("inventory", "assets", "approved", "advisories", "checklist",
                         "schedule", "controls")
        }
        cls.initial = payload(FixtureInputs.model_validate(cls.inputs), "2026-12-01")
        cls.server = HTTPServer(("127.0.0.1", 0), create_handler(cls.initial, "2026-12-01"))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def request(self, method: str, path: str, body: str | None = None,
                headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        result = response.status, response.read(), dict(response.getheaders())
        connection.close()
        return result

    def test_ui_and_assets_served_with_security_headers(self) -> None:
        for route, content_type in (("/", "text/html"), ("/app.js", "text/javascript"),
                                     ("/styles.css", "text/css")):
            with self.subTest(route=route):
                status, body, headers = self.request("GET", route)
                self.assertEqual(status, 200)
                self.assertTrue(headers["Content-Type"].startswith(content_type))
                self.assertGreater(len(body), 1000)
                self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
                self.assertEqual(headers["X-Content-Type-Options"], "nosniff")

    def test_matching_data_is_real_and_deterministic(self) -> None:
        first = self.request("GET", "/api/data")[1]
        second = self.request("GET", "/api/data")[1]
        self.assertEqual(first, second)
        data = json.loads(first)
        self.assertEqual((len(data["findings"]), len(data["proposals"])), (10, 7))
        self.assertIsNone(data["reference"])
        self.assertIn("not implemented", data["capabilities"]["scheduler"])

    def test_valid_import_has_no_reference_decisions(self) -> None:
        status, raw, _ = self.request("POST", "/api/match", json.dumps(self.inputs),
                                       {"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["source"], "imported")
        self.assertIsNone(data["reference"])
        self.assertEqual(len(data["findings"]), 10)
        self.assertEqual(data["as_of"], "2026-12-01")
        self.assertEqual(len(data["input_hashes"]["uploaded_bundle"]), 64)

    def test_malformed_row_rejects_dataset_with_visible_error(self) -> None:
        inputs = copy.deepcopy(self.inputs)
        inputs["inventory"][0]["sha256"] = "bad"
        status, raw, _ = self.request("POST", "/api/match", json.dumps(inputs),
                                       {"Content-Type": "application/json"})
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(raw)["input_errors"][0]["loc"], ["inventory", 0, "sha256"])

    def test_duplicate_inventory_rejected(self) -> None:
        inputs = copy.deepcopy(self.inputs)
        inputs["inventory"].append(inputs["inventory"][0])
        status, raw, _ = self.request("POST", "/api/match", json.dumps(inputs),
                                       {"Content-Type": "application/json"})
        self.assertEqual(status, 422)
        self.assertIn("duplicate inventory", raw.decode())

    def test_hostile_text_roundtrips_as_json_not_markup(self) -> None:
        inputs = copy.deepcopy(self.inputs)
        inputs["inventory"][0]["signer"] = '<script>alert(1)</script>|`\n\u202e'
        status, raw, _ = self.request("POST", "/api/match", json.dumps(inputs),
                                       {"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["inputs"]["inventory"][0]["signer"],
                         inputs["inventory"][0]["signer"])

    def test_missing_fields_json_errors_and_oversized_requests(self) -> None:
        for body in ("{}", "not json", '["wrong"]'):
            with self.subTest(body=body):
                status, raw, _ = self.request("POST", "/api/match", body,
                                               {"Content-Type": "application/json"})
                self.assertEqual(status, 422)
                self.assertTrue(json.loads(raw)["input_errors"])
        status, _, _ = self.request("POST", "/api/match", "", {
            "Content-Type": "application/json", "Content-Length": str(50 * 1024 * 1024 + 1)})
        self.assertEqual(status, 413)

    def test_no_arbitrary_path_or_cross_origin_access(self) -> None:
        self.assertEqual(self.request("GET", "/../models.py")[0], 404)
        self.assertEqual(self.request("GET", "/api/match")[0], 404)
        self.assertEqual(self.request("POST", "/api/data", "{}")[0], 404)
        self.assertEqual(self.request("POST", "/api/match", "{}",
                                      {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.request("POST", "/api/match", "{}", {
            "Content-Type": "application/json", "Origin": "https://example.invalid"})[0], 403)


if __name__ == "__main__":
    unittest.main()
