import pytest

from ratelimit import SlidingWindowLimiter


# ---------------------------------------------------------------- rate limiter (unit)

def test_limiter_blocks_after_max_and_recovers():
    lim = SlidingWindowLimiter(3, window_seconds=60)
    assert [lim.check("a", now=t)[0] for t in (0, 1, 2, 3)] == [True, True, True, False]
    allowed, retry_after = lim.check("a", now=3)
    assert not allowed and 56 < retry_after <= 57
    assert lim.check("b", now=3)[0] is True          # other clients unaffected
    assert lim.check("a", now=60.5)[0] is True       # oldest hit expired


def test_limiter_zero_disables_and_memory_is_bounded():
    assert all(SlidingWindowLimiter(0).check("x")[0] for _ in range(100))
    lim = SlidingWindowLimiter(2, 60, max_tracked_keys=4)
    for i in range(20):
        lim.check(f"k{i}", now=100 + i)
    assert len(lim._hits) <= 4


# ---------------------------------------------------------------- rate limiter (HTTP)

def test_heavy_endpoints_return_429_with_retry_after(client, main, png_bytes):
    main.heavy_limiter.max_requests = 3
    files = {"file": ("rl.png", png_bytes, "image/png")}
    codes = [client.post("/detect/image", files=files).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    r = client.post("/detect/image", files=files)
    assert int(r.headers["retry-after"]) >= 1
    assert "Too many requests" in r.json()["error"]


def test_unlimited_paths_are_not_throttled(client, main):
    main.heavy_limiter.max_requests = 1
    main.light_limiter.max_requests = 1
    assert all(client.get("/health").status_code == 200 for _ in range(5))
    assert all(client.get("/").status_code == 200 for _ in range(5))


def test_light_limiter_is_independent(client, main):
    main.light_limiter.max_requests = 2
    assert [client.get("/keys/new").status_code for _ in range(3)] == [200, 200, 429]


# ---------------------------------------------------------------- upload / parameter limits

def test_oversize_image_gets_413(client, main, monkeypatch, png_bytes):
    monkeypatch.setattr(main, "MAX_IMAGE_BYTES", 1000)
    for endpoint in ("/detect/image", "/watermark/image"):
        r = client.post(endpoint, files={"file": ("big.png", png_bytes, "image/png")})
        assert r.status_code == 413, endpoint
        assert "too large" in r.json()["error"].lower()


def test_oversize_video_gets_413(client, main, monkeypatch):
    monkeypatch.setattr(main, "MAX_VIDEO_BYTES", 1000)
    r = client.post("/detect/video", files={"file": ("big.mp4", b"0" * 5000, "video/mp4")})
    assert r.status_code == 413


def test_clamp():
    from main import clamp
    assert (clamp(-5, 1, 30), clamp(0, 1, 30), clamp(7, 1, 30), clamp(9999, 1, 30)) == (1, 1, 7, 30)


def test_frames_to_check_is_capped(client, main, monkeypatch):
    seen = {}

    def fake_detect(content, frames_to_check):
        seen["frames"] = frames_to_check
        return {"is_fake": False, "fake_probability": 0.1, "frame_results": [], "frames_analyzed": 0}

    monkeypatch.setattr(main, "detect_deepfake_video_bytes", fake_detect)
    files = {"file": ("v.mp4", b"x", "video/mp4")}
    for sent, expected in ((9999, main.MAX_FRAMES_TO_CHECK), (0, 1), (-4, 1), (12, 12)):
        r = client.post("/detect/video", files=files, data={"frames_to_check": sent})
        assert r.status_code == 200
        assert seen["frames"] == expected


def test_frame_stride_is_capped(client, main, monkeypatch):
    seen = {}

    def fake_embed(content, signature, frames_stride, quant, seed):
        seen["stride"] = frames_stride
        return b"fake-video"

    monkeypatch.setattr(main, "embed_watermark_video_bytes", fake_embed)
    files = {"file": ("stride.mp4", b"x", "video/mp4")}
    for sent, expected in ((0, 1), (10**6, main.MAX_FRAME_STRIDE), (25, 25)):
        r = client.post("/watermark/video", files=files, data={"frame_stride": sent})
        assert r.status_code == 200
        assert seen["stride"] == expected


# ---------------------------------------------------------------- API-key authentication

def test_no_auth_required_by_default(client):
    assert client.get("/keys/new").status_code == 200
    assert client.get("/health").json()["auth_required"] is False


def test_api_key_required_when_configured(client, main, monkeypatch):
    monkeypatch.setattr(main, "API_KEY", "s3cret-key")

    r = client.get("/keys/new")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "ApiKey"
    assert client.get("/keys/new", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/keys/new", headers={"X-API-Key": "s3cret-key"}).status_code == 200

    # every API route is protected, not just /keys
    for method, path in (("post", "/detect/image"), ("post", "/watermark/image"), ("post", "/verify/image")):
        assert getattr(client, method)(path).status_code == 401, path

    # the page, health and docs stay reachable so the UI can ask for the key
    assert client.get("/").status_code == 200
    health = client.get("/health").json()
    assert health["auth_required"] is True and "s3cret" not in str(health)
    assert client.get("/openapi.json").status_code == 200


def test_failed_key_guesses_are_rate_limited(client, main, monkeypatch):
    monkeypatch.setattr(main, "API_KEY", "s3cret-key")
    main.light_limiter.max_requests = 3
    codes = [client.get("/keys/new", headers={"X-API-Key": f"guess{i}"}).status_code for i in range(5)]
    assert codes == [401, 401, 401, 429, 429]


# ---------------------------------------------------------------- misc hardening

def test_debug_endpoint_disabled_by_default(client, monkeypatch, png_bytes):
    files = {"original_file": ("d.png", png_bytes, "image/png")}
    assert client.post("/debug_simple", files=files).status_code == 404
    monkeypatch.setenv("ENABLE_DEBUG_ENDPOINTS", "1")
    assert client.post("/debug_simple", files=files).status_code == 200


def test_cors_only_allows_configured_origins(client):
    ok = client.get("/health", headers={"Origin": "http://localhost:8000"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:8000"
    bad = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in bad.headers


def test_no_credentials_in_source():
    """Regression: API secrets must come from the environment, never the source tree."""
    import re
    from pathlib import Path
    backend = Path(__file__).resolve().parents[1]
    pattern = re.compile(r"(API_KEY|API_SECRET|SECRET|TOKEN)\s*=\s*[\"'][A-Za-z0-9+/=:_-]{12,}[\"']")
    offenders = [
        f"{p.name}:{i}"
        for p in backend.glob("*.py")
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
        if pattern.search(line)
    ]
    assert not offenders, f"hardcoded credential-looking strings: {offenders}"
