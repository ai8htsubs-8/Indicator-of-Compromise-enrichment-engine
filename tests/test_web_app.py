"""Local HTTP contract tests; provider requests are blocked in every test."""

import csv
import http.client
import json
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

import ioc_engine
import web_app


ROOT = Path(__file__).resolve().parents[1]
EMPTY_CONFIG = {
    "providers": {"virustotal": "", "otx": "", "abuseipdb": ""},
    "engine": {"timeout": 1, "retries": 1, "backoff": 0},
}


class WebAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), web_app.WebHandler)
        cls.server.daemon_threads = True
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        self.http_get = self.enterContext(
            patch("engine_service.Http.get", side_effect=AssertionError("External HTTP is forbidden in local tests"))
        )
        self.config = self.enterContext(patch("engine_service.load_config", return_value=EMPTY_CONFIG))
        self.enterContext(patch("web_app.load_config", self.config))
        self.enterContext(patch.object(web_app.WebHandler, "log_message"))

    def tearDown(self):
        self.http_get.assert_not_called()

    def request(self, method, path, payload=None, *, raw=None, headers=None):
        request_headers = {"Content-Type": "application/json"}
        request_headers.update(headers or {})
        body = raw if raw is not None else (json.dumps(payload) if payload is not None else None)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            data = response.read().decode("utf-8")
            content_type = response.getheader("Content-Type", "")
            return response.status, json.loads(data) if "application/json" in content_type else data
        finally:
            connection.close()

    def test_health(self):
        status, body = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")

    def test_examples_match_repository_json(self):
        expected = json.loads((ROOT / "examples" / "iocs.json").read_text(encoding="utf-8"))
        status, body = self.request("GET", "/api/examples")
        self.assertEqual(status, 200)
        self.assertEqual(body["indicators"], expected["indicators"])

    def test_six_examples_classify_without_network(self):
        with (ROOT / "examples" / "iocs.csv").open(newline="", encoding="utf-8") as source:
            indicators = [row[0] for row in csv.reader(source) if row]
        status, body = self.request("POST", "/api/analyze", {"indicators": indicators})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["total"], 6)
        self.assertEqual(body["by_type"], {"ip": 1, "domain": 1, "url": 1, "hash": 3})
        self.assertEqual(body["mode"], "classification")
        self.assertEqual([row["indicator"] for row in body["enrichments"]], indicators)
        for row in body["enrichments"]:
            self.assertEqual(row["findings"], [])
            self.assertIn("lookups", row)
        self.assertIsInstance(body["markdown"], str)
        self.assertIsInstance(body["warnings"], list)
        self.assertIn("Missing findings do not establish that an indicator is safe.", body["markdown"])

    def test_text_input_trims_and_deduplicates(self):
        status, body = self.request(
            "POST", "/api/analyze", {"text": "  8.8.8.8  \n\ngoogle.com\n8.8.8.8\n", "providers": []}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["total"], 2)
        self.assertEqual(body["by_type"], {"ip": 1, "domain": 1})
        self.assertEqual(body["mode"], "classification")

    def test_unavailable_providers_are_skipped(self):
        status, body = self.request(
            "POST", "/api/analyze",
            {"indicators": ["8.8.8.8"], "providers": ["virustotal", "otx", "abuseipdb"]},
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["mode"], "classification")
        self.assertEqual(body["enrichments"][0]["findings"], [])
        self.assertEqual(
            {lookup["provider"]: lookup["status"] for lookup in body["enrichments"][0]["lookups"]},
            {"virustotal": "not_configured", "otx": "not_configured", "abuseipdb": "not_configured"},
        )
        self.assertTrue(body["warnings"])

    def test_unknown_indicator_is_reported_without_verdict(self):
        status, body = self.request(
            "POST", "/api/analyze", {"indicators": ["not an indicator"], "providers": ["virustotal"]}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["by_type"], {"unknown": 1})
        self.assertEqual(body["enrichments"][0]["findings"], [])
        self.assertEqual(body["enrichments"][0]["lookups"][0]["status"], "unsupported")

    def test_invalid_json_rejected(self):
        status, body = self.request("POST", "/api/analyze", raw='{"indicators":')
        self.assertEqual(status, 400, body)

    def test_invalid_input_shapes_rejected(self):
        for payload in [None, [], {}, {"text": "  \n"}, {"text": 3}, {"text": ["8.8.8.8"]},
                        {"indicators": []}, {"indicators": [""]},
                        {"indicators": "8.8.8.8"}, {"indicators": [3]}]:
            with self.subTest(payload=payload):
                status, body = self.request("POST", "/api/analyze", raw=json.dumps(payload))
                self.assertEqual(status, 400, body)

    def test_provider_names_validated(self):
        for providers in [["unrecognized-provider"], "virustotal", [1]]:
            with self.subTest(providers=providers):
                status, body = self.request(
                    "POST", "/api/analyze", {"indicators": ["8.8.8.8"], "providers": providers}
                )
                self.assertEqual(status, 400, body)

    def test_limit_applies_to_unique_indicators(self):
        indicators = [f"192.0.2.{number}" for number in range(1, 26)]
        status, body = self.request("POST", "/api/analyze", {"indicators": indicators + indicators})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["total"], 25)
        status, body = self.request(
            "POST", "/api/analyze", {"indicators": indicators + ["192.0.2.26"]}
        )
        self.assertEqual(status, 400, body)

    def test_foreign_origin_rejected(self):
        status, body = self.request(
            "POST", "/api/analyze", {"indicators": ["8.8.8.8"]},
            headers={"Origin": "https://untrusted.example"},
        )
        self.assertEqual(status, 403, body)

    def test_foreign_host_rejected(self):
        status, body = self.request("GET", "/api/status", headers={"Host": "untrusted.example"})
        self.assertEqual(status, 403, body)

    def test_local_origin_is_accepted(self):
        status, body = self.request(
            "POST", "/api/analyze", {"text": "8.8.8.8"},
            headers={"Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(status, 200, body)

    def test_configuration_and_arbitrary_files_are_not_served(self):
        for path in ["/config.toml", "/config.example.toml", "/ioc_engine.py", "/../config.toml", "/%2e%2e/config.toml"]:
            with self.subTest(path=path):
                status, _ = self.request("GET", path)
                self.assertEqual(status, 404)

    def test_status_exposes_configuration_flags_without_secrets(self):
        secret = "unit-test-private-provider-key"
        self.config.return_value = {
            "providers": {"virustotal": secret, "otx": "", "abuseipdb": ""},
            "engine": EMPTY_CONFIG["engine"],
        }
        status, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200, body)
        self.assertNotIn(secret, json.dumps(body))
        providers = {provider["id"]: provider for provider in body["providers"]}
        self.assertEqual(set(providers), {"virustotal", "otx", "abuseipdb"})
        self.assertIs(providers["virustotal"]["configured"], True)
        self.assertIs(providers["otx"]["configured"], False)
        self.assertIs(providers["abuseipdb"]["configured"], False)
        for provider in providers.values():
            self.assertEqual(set(provider), {"id", "label", "supported", "configured"})


class OfflineCliTests(unittest.TestCase):
    def test_offline_flag_ignores_provider_selection_and_writes_reports(self):
        with TemporaryDirectory() as directory:
            output_json = Path(directory) / "json" / "report.json"
            output_markdown = Path(directory) / "markdown" / "summary.md"
            arguments = [
                "ioc_engine.py", "--input", str(ROOT / "examples" / "iocs.csv"),
                "--offline", "--providers", "virustotal", "--config", "missing-config.toml",
                "--out-json", str(output_json), "--out-md", str(output_markdown),
            ]
            with (
                patch("sys.argv", arguments),
                patch("engine_service.Http.get", side_effect=AssertionError("Offline CLI must not use HTTP")) as http_get,
                patch("ioc_engine.load_config") as config_loader,
                patch("ioc_engine.console"),
            ):
                ioc_engine.main()
                http_get.assert_not_called()
                config_loader.assert_not_called()
            report = json.loads(output_json.read_text(encoding="utf-8"))
            markdown = output_markdown.read_text(encoding="utf-8")
            self.assertEqual(report["total"], 6)
            self.assertEqual(report["by_type"], {"ip": 1, "domain": 1, "url": 1, "hash": 3})
            self.assertEqual(report["mode"], "classification")
            for row in report["enrichments"]:
                self.assertEqual(row["findings"], [])
                self.assertEqual(row["lookups"], [])
                self.assertIn(row["indicator"], markdown)
            self.assertIn("Mode: classification", markdown)
            self.assertIn("Missing findings do not establish that an indicator is safe.", markdown)


if __name__ == "__main__":
    unittest.main()
