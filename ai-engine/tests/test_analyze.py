from __future__ import annotations

import base64
import io
import unittest

from fastapi.testclient import TestClient
from PIL import Image

from app.main import app


class AnalyzeEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_health_reports_forensics(self) -> None:
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["forensicsEnabled"])

    def test_empty_request_rejected(self) -> None:
        resp = self.client.post("/analyze", json={"text": "   "})
        self.assertEqual(resp.status_code, 400)

    def test_phishing_sms_flags_evidence_and_highlights(self) -> None:
        resp = self.client.post(
            "/analyze",
            json={
                "text": (
                    "URGENT: Your HDFC Bank KYC expired today. Share your OTP immediately "
                    "at https://hdfc-kyc-verify.support/login"
                ),
                "url": "https://hdfc-kyc-verify.support/login",
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertGreaterEqual(data["risk_score"], 70)
        self.assertEqual(data["risk_band"], "critical")
        self.assertTrue(len(data["highlights"]) >= 2)
        self.assertTrue(any(e["status"] == "observed" for e in data["evidence"]))
        self.assertTrue(len(data["next_steps"]) >= 3)

    def test_ambiguous_claim_widens_uncertainty(self) -> None:
        resp = self.client.post(
            "/analyze",
            json={
                "text": (
                    "According to a leaked study, 92% of doctors say this miracle cure works! "
                    "Share before they delete it."
                )
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn(data["uncertainty"]["level"], ("moderate", "high"))
        self.assertTrue(any(e["status"] == "unverified" for e in data["evidence"]))

    def test_image_ela_runs_and_returns_preview(self) -> None:
        img = Image.new("RGB", (128, 128), color=(40, 80, 120))
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=92)
        encoded = base64.b64encode(buf.getvalue()).decode("ascii")

        resp = self.client.post(
            "/analyze",
            json={
                "media": {
                    "base64_data": encoded,
                    "mime_type": "image/jpeg",
                    "file_name": "sample.jpg",
                }
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(data["media_forensics"]["ela_performed"])
        self.assertTrue(data["media_forensics"]["ela_preview_data_url"].startswith("data:image/png;base64,"))


if __name__ == "__main__":
    unittest.main()
