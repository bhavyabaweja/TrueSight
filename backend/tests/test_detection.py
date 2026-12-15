import deepfake_detection_api as api


def test_health_reports_local_detection_without_credentials(client):
    d = client.get("/health").json()["detection"]
    assert d == {"mode": "local", "provider": "Local heuristic"}


def test_detection_status_reports_cloud_only_with_credentials(monkeypatch):
    monkeypatch.setattr(api, "API_PROVIDER", "sightengine")
    monkeypatch.setattr(api, "SIGHTENGINE_API_USER", "u")
    monkeypatch.setattr(api, "SIGHTENGINE_API_SECRET", "s")
    assert api.detection_status() == {"mode": "cloud", "provider": "Sightengine"}
    monkeypatch.setattr(api, "SIGHTENGINE_API_SECRET", "")
    assert api.detection_status()["mode"] == "local"


def test_detect_image_local_fallback(client, png_bytes):
    r = client.post("/detect/image", files={"file": ("det.png", png_bytes, "image/png")})
    assert r.status_code == 200
    body = r.json()
    assert body["method"] == "local_heuristic"
    assert 0 <= body["fake_probability"] <= 1
    assert body["warning"]                       # the UI must be told it's the weak fallback
    assert body["heatmap_overlay_base64"]


def test_detect_image_result_is_cached(client, png_bytes):
    files = {"file": ("cache.png", png_bytes, "image/png")}
    first = client.post("/detect/image", files=files).json()
    second = client.post("/detect/image", files=files).json()
    assert second["from_cache"] is True
    assert second["fake_probability"] == first["fake_probability"]


def test_detect_rejects_bad_input(client):
    r = client.post("/detect/image", files={"file": ("x.txt", b"hello", "text/plain")})
    assert r.status_code == 400
    r = client.post("/detect/image", files={"file": ("broken.png", b"nope", "image/png")})
    assert r.status_code == 400
    r = client.post("/detect/video", files={"file": ("x.png", b"nope", "image/png")})
    assert r.status_code == 400


def test_provider_failure_falls_back_to_local(monkeypatch):
    import numpy as np
    monkeypatch.setattr(api, "API_PROVIDER", "sightengine")
    monkeypatch.setattr(api, "SIGHTENGINE_API_USER", "u")
    monkeypatch.setattr(api, "SIGHTENGINE_API_SECRET", "s")
    monkeypatch.setattr(api, "detect_with_sightengine", lambda b: None)   # simulate API outage
    # unique pixels so a cached result from another test can't be returned
    img = np.random.default_rng(12345).integers(0, 255, (128, 128, 3), dtype=np.uint8)
    result = api.detect_deepfake_image(img)
    assert result["method"] == "local_heuristic"
