import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cti"))
import zeroescape_cti as cti
import cti_monitor as monitor


class CTITest(unittest.TestCase):
    def test_internal_ip_is_not_sent(self):
        with patch.object(cti.requests, "get") as request:
            result = cti.enrich_ip("10.77.77.101")
            self.assertEqual(result["status"], "external_lookup_skipped")
            request.assert_not_called()

    def test_invalid_ip(self):
        self.assertEqual(cti.enrich_ip("not-an-ip")["status"], "invalid_ip")

    def test_public_lookup_mocked(self):
        with patch.object(cti, "abuseipdb_check", return_value={"abuse_confidence_score": 0}), \
             patch.object(cti, "virustotal_check", return_value={"analysis_stats": {"malicious": 0}}):
            result = cti.enrich_ip("8.8.8.8")
            self.assertEqual(result["classification"], "public_ip")
            self.assertEqual(result["virustotal"]["analysis_stats"]["malicious"], 0)

    def test_cache_and_session_metadata(self):
        monitor.cache.clear()
        event={"eventid":"cowrie.session.connect","src_ip":"10.77.77.101","session":"demo1"}
        first=monitor.process_connection(event)
        next_result=monitor.process_connection(dict(event, session="demo2"))
        self.assertFalse(first["cache_hit"])
        self.assertTrue(next_result["cache_hit"])
        self.assertEqual(next_result["session_id"],"demo2")
        self.assertIsNone(monitor.process_connection({"eventid":"cowrie.login.success"}))


if __name__ == "__main__":
    unittest.main()
