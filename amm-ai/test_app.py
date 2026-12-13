import unittest
from unittest.mock import patch

import numpy as np

import app
from train import CLASSES, FEATURES, generate_examples


class ModbusParsingTests(unittest.TestCase):
    def test_conpot_ascii_hex_pdus(self):
        cases = (
            ("b'0600000dac'", 6, 0),
            ("b'050001ff00'", 5, 1),
            ("b'1000000003060bb800552134'", 16, 0),
        )
        for request, function_code, address in cases:
            with self.subTest(request=request):
                event = {"protocol": "modbus", "request": request}
                parsed = app.parse_modbus_request(event)
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed["function_code"], function_code)
                self.assertEqual(parsed["start_address"], address)
                self.assertIn(function_code, app.function_codes(event))

    def test_edge_mbap_payload(self):
        event = {
            "protocol": "modbus",
            "first_payload_hex": "000100000006010300010001",
        }
        parsed = app.parse_modbus_request(event)
        self.assertEqual(parsed["function_code"], 3)
        self.assertEqual(parsed["start_address"], 1)
        self.assertIn(3, app.function_codes(event))


class FTPParsingTests(unittest.TestCase):
    def test_failed_login_and_honey_file_retrieval_features(self):
        events = [
            {"protocol": "ftp", "request": "b'USER tester\\r\\n'", "timestamp": "2026-01-01T00:00:00Z"},
            {"protocol": "ftp", "request": "b'PASS incorrect\\r\\n'", "response": "b'530 Login incorrect.\\r\\n'", "timestamp": "2026-01-01T00:00:01Z"},
            {"protocol": "ftp", "request": "b'RETR scada_service_creds.env\\r\\n'", "timestamp": "2026-01-01T00:00:02Z"},
        ]
        normalized = [app.normalize_event(event, "192.0.2.10") for event in events]
        features = app.feature_vector(normalized)
        self.assertEqual(features["ftp_failed_logins"], 1)
        self.assertEqual(features["ftp_file_retrievals"], 1)
        self.assertEqual(features["ftp_credential_retrievals"], 1)
        _, evidence = app.explicit_evidence(normalized, features)
        self.assertTrue(any("scada_service_creds.env" in item for item in evidence))

    def test_ftp_honey_token_login_is_detected_without_exposing_password(self):
        events = [
            {"protocol": "ftp", "request": "b'USER svc_scada_maint\\r\\n'", "response": "b'331 Password required.\\r\\n'", "timestamp": "2026-01-01T00:00:00Z"},
            {"protocol": "ftp", "request": "b'PASS [REDACTED]\\r\\n'", "response": "b'230 Login successful.\\r\\n'", "timestamp": "2026-01-01T00:00:01Z"},
        ]
        normalized = [app.normalize_event(event, "192.0.2.10") for event in events]
        with patch.dict("os.environ", {"AMM_HONEY_TOKEN_USER": "svc_scada_maint"}):
            features = app.feature_vector(normalized)
            _, evidence = app.explicit_evidence(normalized, features)
        self.assertEqual(features["ftp_honey_token_logins"], 1)
        self.assertTrue(any("FTP honey-token account accepted" in item for item in evidence))
        self.assertFalse(any("REDACTED" in item for item in evidence))


class IsolationForestCalibrationTests(unittest.TestCase):
    def test_baseline_and_attack_prototypes_separate(self):
        rows, labels = generate_examples(per_class=600)
        normal_rows = rows[labels == CLASSES.index("Normal_Plant_Baseline")]
        normal = np.median(normal_rows, axis=0)
        attack = np.asarray([
            120.0, 0.01, 0.2, 8.0, 0.95, 1.0, 8.0, 1.0,
            4.0, 1.0, 12.0, 160.0, 5.0, 1.0, 3.0, 1.0,
        ])
        normal_score = app._normal_anomaly_score(float(app.anomaly_model.score_samples([normal])[0]))
        attack_score = app._normal_anomaly_score(float(app.anomaly_model.score_samples([attack])[0]))
        self.assertLess(normal_score, 0.25, normal_score)
        self.assertGreater(attack_score, 0.65, attack_score)


if __name__ == "__main__":
    unittest.main(verbosity=2)
