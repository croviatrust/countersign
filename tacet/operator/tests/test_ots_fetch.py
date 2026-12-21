import unittest
from unittest.mock import patch

from tacet_operator.ots_fetch import MAX_BYTES, fetch_anchor

REF = "https://croviatrust.com/registry/data/tacet/ots/1962.ots"


@patch("http.client.HTTPSConnection")
class TestFetch(unittest.TestCase):
    def test_allowed(self, tls):
        response = tls.return_value.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b"fixture"
        self.assertEqual(fetch_anchor(REF, "test"), b"fixture")
        tls.assert_called_once_with("croviatrust.com", timeout=10)
        response.read.assert_called_once_with(MAX_BYTES + 1)

    def test_reject(self, tls):
        for ref in (None, "https://example.org/", REF + "?a", REF + "/"):
            with self.assertRaises(ValueError):
                fetch_anchor(ref, "test")
        tls.assert_not_called()

    def test_redirect(self, tls):
        response = tls.return_value.getresponse.return_value.__enter__.return_value
        response.status = 302
        with self.assertRaises(OSError):
            fetch_anchor(REF, "test")
        response.read.assert_not_called()
        self.assertEqual(tls.return_value.request.call_count, 1)

    def test_bound(self, tls):
        response = tls.return_value.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = bytes(MAX_BYTES + 1)
        with self.assertRaises(ValueError):
            fetch_anchor(REF, "test")
