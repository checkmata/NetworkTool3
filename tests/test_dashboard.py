import importlib
import os
import tempfile
import unittest
from unittest.mock import patch


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        environment = patch.dict(os.environ, {"OPENNMS_DATA_DIR": cls.directory.name})
        environment.start()
        cls.addClassCleanup(environment.stop)
        cls.dashboard = importlib.import_module("app")

    def setUp(self):
        self.client = self.dashboard.app.test_client()

    def test_invalid_lookback(self):
        for hours in ("0", "169", "abc"):
            with self.subTest(hours=hours):
                self.assertEqual(self.client.get(f"/api/metrics/historical?hours={hours}").status_code, 400)

    def test_invalid_simulation_setting(self):
        response = self.client.post("/api/settings/simulation", json={"enabled": "false"})
        self.assertEqual(response.status_code, 400)

    def test_history_reads_detection_output(self):
        with patch.object(self.dashboard.detector, "detect_anomalies_advanced", return_value={}):
            with patch.object(self.dashboard.detector.collector, "get_latest_data", return_value={"cpu_load": 1}):
                self.assertEqual(self.client.post("/api/anomalies/detect").status_code, 200)
        history = self.client.get("/api/anomalies/history").get_json()
        self.assertGreaterEqual(history["total"], 1)
        self.assertEqual(history["history"][-1]["data"], {"cpu_load": 1})
