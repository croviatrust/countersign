"""Output metadata contract tests. jsonschema is a test-only dependency."""
import http.client
import json
import threading
import unittest
from unittest.mock import Mock, patch
from jsonschema import Draft7Validator, ValidationError
import test_tools


class OutputSchemas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_urlopen = test_tools.urllib.request.urlopen
        test_tools.Contracts.setUpClass()
        cls.mcp = test_tools.Contracts.mcp
        cls.schemas = {t["name"]: t["outputSchema"] for t in cls.mcp.rpc(
            {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})["result"]["tools"]}

    @classmethod
    def tearDownClass(cls):
        test_tools.Contracts.tearDownClass()
        test_tools.urllib.request.urlopen = cls.old_urlopen

    def call(self, name, arguments=None):
        req = {"jsonrpc":"2.0", "id": 1, "method":"tools/call",
               "params":{"name":name, "arguments":arguments or {}}}
        current = self.mcp.rpc(req)["result"]
        for version in ("2024-11-05", "2025-03-26"):
            self.assertEqual(self.mcp.rpc(req, version)["result"], current)
        if "structuredContent" in current:
            structured = current["structuredContent"]
            self.assertEqual(json.loads(current["content"][0]["text"]), structured)
            Draft7Validator(self.schemas[name]).validate(structured)
            return structured
        self.assertTrue(current["isError"])
        return current

    def test_schema_metadata_valid_and_complete(self):
        self.assertEqual(len(self.schemas), 8)
        for name, schema in self.schemas.items():
            with self.subTest(tool=name):
                self.assertEqual(schema["type"], "object")
                Draft7Validator.check_schema(schema)

    def test_http_negotiated_metadata_legacy_fallback(self):
        server = self.mcp.ThreadingHTTPServer(("127.0.0.1", 0), self.mcp.Handler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        def rpc(method, params=None, protocol=None):
            h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
            if protocol is not None:
                h["MCP-Protocol-Version"] = protocol
            c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                c.request("POST", "/mcp", json.dumps({"jsonrpc":"2.0", "id":2,
                    "method":method, "params":params or {}}), h)
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                return json.loads(r.read())["result"]
            finally:
                c.close()
        try:
            self.assertEqual(rpc("initialize", {"protocolVersion":"2025-06-18"})["protocolVersion"],
                             "2025-06-18")
            modern = rpc("tools/list", protocol="2025-06-18")["tools"]
            result = rpc("tools/call", {"name":"crovia_vs_causari"}, "2025-06-18")
            Draft7Validator(self.schemas["crovia_vs_causari"]).validate(result["structuredContent"])
            for proto in (None, "2024-11-05", "2025-03-26"):
                self.assertEqual(rpc("tools/list", protocol=proto)["tools"],
                                 [{k:v for k,v in m.items() if k != "outputSchema"} for m in modern])
                self.assertEqual(rpc("tools/call", {"name":"crovia_vs_causari"}, proto), result)
        finally:
            server.shutdown()
            server.server_close()
            t.join()

    def test_status_latest_missing_nullable_and_integer_epoch(self):
        self.call("crovia_status")
        with patch.object(self.mcp, "load", return_value=None):
            result = self.call("crovia_status")
            self.assertIsNone(result["as_of"])
            self.assertIsNone(result["tacet"]["latest_epoch"])
        with patch.object(self.mcp, "load", side_effect=[{"latest_epoch":2316},{},{},{}]*3):
            self.assertEqual(self.call("crovia_status")["tacet"]["latest_epoch"], 2316)

    def test_lookup_variants_and_archive_distinction(self):
        for model in ("", "mistral", "unknown/model", "Qwen/Qwen3-32B", "mistralai/Mistral-Small"):
            self.call("lookup_model", {"model":model})
        archive = {"collector":"autonomous_observer","first_seen":"2026-01-31",
                   "last_seen":"2026-05-01","observed_days":62,"observations":8}
        live = {"last_result":False,"observations":3,"negative":2}
        fixtures = [(None, archive, "archive_only"), (live, archive, "no_disclosure_found"),
                    (dict(live, last_result=True), None, "disclosure_found"),
                    (dict(live,last_result=None), None,"pending"), (None,dict(archive,collector="tacet"),None)]
        for l,a,expected in fixtures:
            with self.subTest(verdict=expected):
                with patch.object(self.mcp, "_records", return_value={"example/model":{"live":l,"archive":a}}):
                    out = self.call("lookup_model", {"model":"example/model"})
                self.assertEqual(out.get("verdict"), expected)
                if expected == "archive_only":
                    self.assertIsNone(out["live"])
                    self.assertEqual(out["archive_2026"]["paused_since"], "2026-06-01")
                if expected is None:
                    self.assertIs(out["observed"], False)

    def test_search_variants(self):
        for args in ({}, {"query":"no match"}, {"query":"mistral","limit":1},
                     {"limit":-5},{"limit":500},{"limit":"10"},{"limit":False}):
            self.call("search_models",args)
        self.assertTrue(self.call("search_models",{"limit":"nope"})["isError"])

    def test_proof_variants(self):
        for args in ({},{"model":"no match"},{"model":"Qwen/Qwen3-32B"},
                     {"model":"Qwen/Qwen3-32B","include_bundle":True}):
            self.call("get_silence_proof",args)

    def test_report_and_definition_variants(self):
        for args in ({},{"week":"2026-W38"},{"week":"wrong"},{"week":"2026-W01"}):
            self.call("silence_report",args)
        with patch.object(self.mcp,"load",return_value=None):
            self.call("silence_report")
        for args in ({},{"term":None},{"term":" TACET "},{"term":"wrong"},{"term":13}):
            self.call("explain",args)
        self.call("crovia_vs_causari")

    def test_verifier_error_and_plain_and_wrapped_shapes(self):
        for args in ({},{"seal":"bad json"},{"seal":[]},{"seal":{},"expected_operator_pubkey_hex":None}):
            self.call("verify_seal", args)
        with patch.dict("sys.modules", {"crovia_seal":None}):
            self.assertIsNone(self.call("verify_seal",{"seal":{}})["ok"])
        seal_mod = Mock()
        seal_mod.verify_seal.return_value = Mock(ok=True, seal_id="fixture", issuer_id="fixture",errors=[],warnings=[])
        wrap_mod = Mock()
        wrap_mod.verify_wrapped.return_value = {"ok":True,"seal_ok":True,"seal_id":"fixture",
            "issuer_id":"fixture","strength_verified":2,"silence":{},"errors":[],"warnings":[]}
        with patch.dict("sys.modules", {"crovia_seal":seal_mod,"tacet.wrap":wrap_mod,"tacet_operator":None}):
            self.assertTrue(self.call("verify_seal",{"seal":{}})["ok"])
            self.assertTrue(self.call("verify_seal",{"seal":{"seal":{},"query":{},"proof":{}}})["ok"])
            wrap_mod.verify_wrapped.side_effect = ValueError("fixture error")
            self.assertFalse(self.call("verify_seal",{"seal":{"seal":{},"query":{},"proof":{}}})["ok"])

    def test_schema_rejects_malformed_core_fields(self):
        negatives = {"crovia_status":{"as_of":False}, "lookup_model":{"model":"x","observed":True},
                     "search_models":{"results":[]}, "get_silence_proof":{"proofs":"bad","source":"x"},
                     "verify_seal":{"ok":"true","error":"x"}, "silence_report":{"feed":3,"index":"x"},
                     "explain":{"term":"tacet","definition":3},
                     "crovia_vs_causari":{"crovia":"x","causari":"y","shared":True}}
        for name, bad in negatives.items():
            with self.subTest(tool=name), self.assertRaises(ValidationError):
                Draft7Validator(self.schemas[name]).validate(bad)


if __name__ == "__main__":
    unittest.main()
