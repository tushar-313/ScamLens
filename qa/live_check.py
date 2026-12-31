"""Local-only cross-service recovery and performance check. Run with AI venv Python."""
import base64
import concurrent.futures
import io
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time

import httpx
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:4176"
API = "http://127.0.0.1:4316"
ENGINE = "http://127.0.0.1:8316"
env = {**os.environ, "GROQ_API_KEY": "", "GEMINI_API_KEY": "", "OPENAI_API_KEY": "", "DATABASE_URL": "", "HOST": "127.0.0.1", "PORT": "4316", "AI_ENGINE_URL": ENGINE, "FRONTEND_ORIGIN": ORIGIN, "ENABLE_RDAP_LOOKUP": "false", "NODE_ENV": "test"}
processes = []


def start_engine():
    process = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8316", "--no-access-log"], cwd=ROOT / "ai-engine", env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    processes.append(process)
    wait(ENGINE)
    return process


def wait(url):
    for _ in range(100):
        try:
            if httpx.get(url + "/health", timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(.1)
    raise RuntimeError("Local service did not start")


def scan(payload):
    started = time.perf_counter()
    response = httpx.post(API + "/trust/analyze", json=payload, headers={"Origin": ORIGIN}, timeout=30)
    return response, round((time.perf_counter() - started) * 1000, 2)


try:
    engine = start_engine()
    gateway = subprocess.Popen(["node", "backend/dist/server.js"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    processes.append(gateway)
    wait(API)
    timings = []
    for _ in range(10):
        response, ms = scan({"text": "FINAL NOTICE: Share your OTP immediately.", "url": "https://paypal-login.example/login"})
        assert response.status_code == 200 and response.json()["gateway"]["engineStatus"] == "ok"
        timings.append(ms)
    report = {"text_url_10_requests_ms": {"min": min(timings), "median": statistics.median(timings), "max": max(timings)}, "media": []}
    for name, size, manipulated in [("normal", (800, 600), False), ("composited", (800, 600), True), ("large", (4000, 3000), True), ("oversized_pixels", (5000, 4000), False)]:
        image = Image.new("RGB", size, (30, 80, 140))
        if manipulated:
            ImageDraw.Draw(image).rectangle((100, 100, 400, 300), fill=(255, 20, 60))
        output = io.BytesIO()
        image.save(output, "JPEG", quality=90)
        response, ms = scan({"media": {"base64_data": base64.b64encode(output.getvalue()).decode(), "mime_type": "image/jpeg", "file_name": name + ".jpg"}})
        body = response.json()
        assert response.status_code == (400 if name == "oversized_pixels" else 200)
        report["media"].append({"sample": name, "pixels": size[0] * size[1], "bytes": len(output.getvalue()), "status": response.status_code, "latency_ms": ms, "score": body.get("risk_score"), "ela": body.get("media_forensics", {}).get("ela_performed")})
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        concurrent_results = list(pool.map(lambda _: scan({"text": "Lunch tomorrow?"}), range(8)))
    report["concurrent_8"] = [{"status": r.status_code, "engine": r.json().get("gateway", {}).get("engineStatus"), "ms": ms} for r, ms in concurrent_results]
    report["resident_kib_after_media"] = {"engine": int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(engine.pid)])), "gateway": int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(gateway.pid)]))}
    engine.terminate()
    engine.wait(timeout=10)
    response, ms = scan({"text": "Share your OTP now"})
    assert response.json()["gateway"]["engineStatus"] == "degraded"
    assert response.json()["analyzed_inputs"]["text"] is False
    report["outage"] = {"status": "PASS", "ms": ms}
    engine = start_engine()
    response, ms = scan({"text": "Share your OTP now"})
    assert response.json()["gateway"]["engineStatus"] == "ok"
    report["recovery"] = {"status": "PASS", "ms": ms}
    report_path = Path(os.getenv("QA_LIVE_RESULTS_PATH", ROOT / "qa/live-results.json"))
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
finally:
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
