import base64
import unittest
from unittest.mock import Mock, call, patch
from urllib.parse import urlsplit

import requests

from providers import all_providers, get_provider
from utils.cache import Cache
from utils.classify import classify_ioc
from utils.http import Http


class ClassificationTests(unittest.TestCase):
    def test_valid_indicator_types(self):
        examples = {
            " 8.8.8.8 ": "ip",
            "2001:db8::1": "ip",
            "::ffff:192.0.2.1": "ip",
            "example.com": "domain",
            "sub-domain.example.com": "domain",
            "https://example.com/path?query=value#fragment": "url",
            "HTTPS://example.com/": "url",
            "d41d8cd98f00b204e9800998ecf8427e": "hash",
            "a" * 40: "hash",
            "b" * 64: "hash",
        }
        for indicator, expected in examples.items():
            with self.subTest(indicator=indicator):
                self.assertEqual(classify_ioc(indicator), expected)

    def test_invalid_inputs_are_not_misclassified_as_domains_or_ips(self):
        examples = (
            "999.1.2.3", "1.2.3.999", "01.2.3.4", "1.2.3", "2001:db8::zz",
            "example-.com", "example.-com", "-example.com", "https://?q=1",
            "https://[broken/", "", "not an indicator",
        )
        for indicator in examples:
            with self.subTest(indicator=indicator):
                self.assertEqual(classify_ioc(indicator), "unknown")


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.http = Mock(spec=Http)
        self.http.get.return_value = {"data": {"found": True}}
        self.cache = Mock(spec=Cache)
        self.cache.get.return_value = None

    def test_builtin_providers_are_registered_on_import(self):
        self.assertEqual(set(all_providers()), {"virustotal", "otx", "abuseipdb"})
        for name in all_providers():
            self.assertTrue(callable(get_provider(name)))

    def test_missing_or_blank_keys_never_make_requests(self):
        for name in all_providers():
            for key in (None, "", "   "):
                with self.subTest(provider=name, key=key):
                    result = get_provider(name)("8.8.8.8", "ip", key, self.http, self.cache)
                    self.assertIsNone(result)
        self.http.get.assert_not_called()

    def test_unsupported_types_never_make_requests(self):
        for name in all_providers():
            with self.subTest(provider=name):
                result = get_provider(name)("not an indicator", "unknown", "test-key", self.http, self.cache)
                self.assertIsNone(result)
        self.http.get.assert_not_called()

    def test_virustotal_uses_unpadded_urlsafe_base64_url_identifier(self):
        indicator = "https://example.com/?a=1&b=2#frag"
        result = get_provider("virustotal")(indicator, "url", "test-key", self.http, self.cache)
        requested_url = self.http.get.call_args.args[0]
        parsed = urlsplit(requested_url)
        self.assertEqual(parsed.netloc, "www.virustotal.com")
        self.assertEqual(parsed.query, "")
        self.assertEqual(parsed.fragment, "")
        self.assertTrue(parsed.path.startswith("/api/v3/urls/"))
        identifier = parsed.path.removeprefix("/api/v3/urls/")
        self.assertRegex(identifier, r"^[A-Za-z0-9_-]+$")
        decoded = base64.urlsafe_b64decode(identifier + "=" * (-len(identifier) % 4)).decode()
        self.assertEqual(decoded, indicator)
        self.assertEqual(result, self.http.get.return_value)
        self.cache.set.assert_called_once_with("virustotal", indicator, result)

    def test_virustotal_path_segments_are_escaped(self):
        get_provider("virustotal")("example.com/?secret#fragment", "domain", "test-key", self.http, self.cache)
        self.assertEqual(
            self.http.get.call_args.args[0],
            "https://www.virustotal.com/api/v3/domains/example.com%2F%3Fsecret%23fragment",
        )

    def test_otx_preserves_entire_url_as_one_path_value(self):
        indicator = "https://example.com/?a=1&b=2#frag"
        get_provider("otx")(indicator, "url", "test-key", self.http, self.cache)
        self.http.get.assert_called_once_with(
            "https://otx.alienvault.com/api/v1/indicators/url/"
            "https%3A%2F%2Fexample.com%2F%3Fa%3D1%26b%3D2%23frag/general",
            headers={"X-OTX-API-KEY": "test-key"},
        )

    def test_otx_routes_ipv6_and_ipv4_to_their_endpoints(self):
        for indicator, path in (("2001:db8::1", "IPv6/2001%3Adb8%3A%3A1"), ("8.8.8.8", "IPv4/8.8.8.8")):
            with self.subTest(indicator=indicator):
                get_provider("otx")(indicator, "ip", "test-key", self.http, self.cache)
                self.assertEqual(
                    self.http.get.call_args.args[0],
                    f"https://otx.alienvault.com/api/v1/indicators/{path}/general",
                )

    def test_abuseipdb_only_requests_ips_with_query_parameters(self):
        provider = get_provider("abuseipdb")
        self.assertIsNone(provider("example.com", "domain", "test-key", self.http, self.cache))
        self.http.get.assert_not_called()
        provider("2001:db8::1", "ip", "test-key", self.http, self.cache)
        self.http.get.assert_called_once_with(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": "test-key", "Accept": "application/json"},
            params={"ipAddress": "2001:db8::1", "maxAgeInDays": 90},
        )

    def test_cached_data_avoids_requests(self):
        cached = {"cached": True}
        self.cache.get.return_value = cached
        for name in all_providers():
            with self.subTest(provider=name):
                self.assertEqual(get_provider(name)("8.8.8.8", "ip", "test-key", self.http, self.cache), cached)
        self.http.get.assert_not_called()

    def test_provider_errors_are_visible_without_exception_secrets(self):
        secret = "sensitive-api-key-must-not-appear"
        self.http.get.side_effect = requests.HTTPError(f"request failed with key {secret}")
        for name in all_providers():
            with self.subTest(provider=name), self.assertLogs(f"providers.{name}", level="WARNING") as logs:
                self.assertIsNone(get_provider(name)("8.8.8.8", "ip", secret, self.http, self.cache))
            message = " ".join(logs.output)
            self.assertIn("HTTPError", message)
            self.assertNotIn(secret, message)
        self.cache.set.assert_not_called()


class HttpTests(unittest.TestCase):
    @staticmethod
    def response(status=200, content=b'{"ok": true}'):
        response = requests.Response()
        response.status_code = status
        response._content = content
        response.url = "https://provider.example/api"
        return response

    @patch("utils.http.time.sleep")
    @patch("utils.http.requests.get")
    def test_exhausted_rate_limits_raise_http_error_without_final_sleep(self, get, sleep):
        get.return_value = self.response(429)
        with self.assertRaises(requests.HTTPError) as caught:
            Http(retries=3, backoff=0.5).get("https://provider.example/api")
        self.assertEqual(caught.exception.response.status_code, 429)
        self.assertEqual(get.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(0.5), call(1.0)])

    @patch("utils.http.time.sleep")
    @patch("utils.http.requests.get")
    def test_transient_timeout_can_recover(self, get, sleep):
        get.side_effect = [requests.Timeout("timed out"), self.response()]
        result = Http(timeout=7, retries=2, backoff=0.5).get(
            "https://provider.example/api", headers={"key": "test"}, params={"ip": "8.8.8.8"},
        )
        self.assertEqual(result, {"ok": True})
        self.assertEqual(get.call_count, 2)
        get.assert_called_with(
            "https://provider.example/api", headers={"key": "test"}, params={"ip": "8.8.8.8"}, timeout=7,
        )
        sleep.assert_called_once_with(0.5)

    @patch("utils.http.time.sleep")
    @patch("utils.http.requests.get")
    def test_one_failed_attempt_does_not_sleep(self, get, sleep):
        get.side_effect = requests.ConnectionError("unavailable")
        with self.assertRaises(requests.ConnectionError):
            Http(retries=1).get("https://provider.example/api")
        sleep.assert_not_called()

    def test_invalid_retry_configuration_is_rejected(self):
        for settings in ({"retries": 0}, {"timeout": 0}, {"backoff": -1}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                Http(**settings)


if __name__ == "__main__":
    unittest.main()
