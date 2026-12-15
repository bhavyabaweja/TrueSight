# TrueSight – Watermarking, Verification & Deepfake Detection

## Overview
TrueSight is a FastAPI service with a single-page frontend that can:

1. **Watermark** images/videos with an Ed25519 digital signature (DWT-QIM embedding).
2. **Verify** a watermarked file against its original and a public key.
3. **Detect** likely AI-generated / deepfake media via a cloud API, with a local fallback.

## Setup

```powershell
pip install -r requirements.txt
copy backend\.env.example backend\.env   # then fill in your API credentials
cd backend
python main.py              # http://localhost:8000  (docs at /docs)
```

### Configuration (environment variables / `.env`)

| Variable | Purpose |
|---|---|
| `DEEPFAKE_API_PROVIDER` | `sightengine` (default), `hive`, or `local` |
| `SIGHTENGINE_API_USER`, `SIGHTENGINE_API_SECRET` | Sightengine credentials |
| `HIVE_API_KEY` | Hive credentials (only if provider is `hive`) |
| `MAX_IMAGE_MB` / `MAX_VIDEO_MB` | Upload size limits (defaults 25 / 200). Larger uploads get HTTP 413 |
| `MAX_FRAMES_TO_CHECK` | Upper bound for `frames_to_check` (default 30); values are clamped to 1..max |
| `RATE_LIMIT_HEAVY_PER_MIN` / `RATE_LIMIT_LIGHT_PER_MIN` | Per-IP requests/minute for `/watermark`, `/verify`, `/detect` (default 20) and `/keys` (default 60). `0` disables. Exceeding returns HTTP 429 with `Retry-After` |
| `TRUESIGHT_API_KEY` | If set, every API call must send `X-API-Key: <value>` (the web UI shows a password box). Unset = open access |
| `ALLOWED_ORIGINS` | Comma-separated CORS origins (default: `localhost:8000`) |
| `ENABLE_DEBUG_ENDPOINTS` | Set to `1` to enable `/debug_simple` (dev only) |

Credentials are **never** hardcoded (they are read from the environment or `backend/.env`). Without them, detection falls back to the
local heuristic (~60 % accuracy, flagged with a `warning` in the response).
`ffmpeg` must be installed for video watermarking.

### Running the tests
```powershell
pip install -r requirements-dev.txt
pytest
```
Tests run against a temporary working directory, force the local detector, and never
call external APIs. `test_video.py` needs `ffmpeg` on PATH and is skipped otherwise.

## Signing model
The signature covers **SHA-256 of the original file**, using Ed25519 (private key = 32-byte seed
as 64 hex characters, public key = 64 hex characters).

- **Client-side signing (default in the web UI):** the browser (WebCrypto Ed25519) generates keys
  and signs the file locally, then uploads only the file, the signature and the public key. The
  server checks the signature against the uploaded file before embedding it. Private keys never
  leave the browser. Requires a browser with Ed25519 WebCrypto support and a secure context
  (`https://` or `localhost`).
- **Legacy / fallback:** if `private_key_hex` is posted instead, the server signs in memory and
  does not store the key.

## Endpoints

| Endpoint | Description |
|---|---|
| `GET /keys/new` | Generate an Ed25519 keypair (hex) on the server. The web UI only uses this if the browser cannot generate keys itself |
| `POST /watermark/image`, `POST /watermark/video` | Embed a signature watermark; returns the watermarked file. Send either `signature_hex` + `public_key_hex` (client-side signing, recommended) or the legacy `private_key_hex` |
| `POST /verify/image`, `POST /verify/video` | Extract the watermark and check it against the original file + public key |
| `POST /detect/image` | Deepfake probability for an image |
| `POST /detect/video` | Samples `frames_to_check` frames and aggregates their scores |
| `GET /health` | Health check |

### Detection (how it really works)

- **Primary:** Sightengine `genai` model (or Hive) via HTTPS. Returns a fake probability.
- **Fallback:** a simple FFT high-frequency-ratio heuristic when no credentials are
  configured or the API call fails (~60 % accuracy).
- **Cache:** results are cached by image hash in `backend/cache/`.
- **Visualization:** the "heatmap" is a colored border and label (REAL / UNCERTAIN /
  SUSPICIOUS / FAKE) drawn on the image. It does **not** localize manipulated regions.
- **Video:** up to `frames_to_check` evenly spaced frames; final score =
  `0.6 × max + 0.4 × mean` of the per-frame probabilities.

Example image response:

```json
{
  "is_fake": false,
  "fake_probability": 0.23,
  "probability_percentage": 23.0,
  "confidence": 0.23,
  "method": "sightengine_api",
  "provider": "Sightengine",
  "from_cache": false,
  "processing_time": 1.2,
  "heatmap_overlay_base64": "iVBORw0KGgo...",
  "warning": null
}
```

## Stored data
Under `backend/storage/` the service saves watermarked outputs and JSON metadata
(original filename, SHA-256, public key, signature, watermark parameters) plus
detection results. **Private keys are never stored** – the user must keep them.
`storage/` and `cache/` are git-ignored.

## Known limitations
- Authentication is a single shared API key (`TRUESIGHT_API_KEY`), not per-user accounts; there are no roles or sessions.
- The legacy `private_key_hex` and `/keys/new` paths still exist for older browsers; prefer client-side signing.
- Rate limiting is in-memory and per process/IP (`backend/ratelimit.py`): it resets on restart,
  is not shared across workers, and ignores `X-Forwarded-For`. Behind a reverse proxy, limit there too.
- Detection quality depends on the third-party API; the local fallback is weak.
- Verification requires the original file (the signature covers the original bytes).
- `backend/experimental/local_model_detection.py` is an earlier, unused local-model experiment kept
  for reference; the app imports `deepfake_detection_api.py`.
- `backend/smoke_test_detection.py` is a manual smoke script; the automated suite is in `backend/tests/`.
- The video watermark/verify test only runs when `ffmpeg` is installed (it passed with FFmpeg 9.0.2 on Windows). Frame extraction supports both `-fps_mode` (FFmpeg >= 5.1) and the older `-vsync`; `ffprobe` is optional (without it the frame rate defaults to 25).
- Datasets such as KoDF, FaceForensics++ and DFDC are noted as possible future
  fine-tuning data; no model is trained or fine-tuned in this project.

## Testing
```powershell
cd backend
python smoke_test_detection.py     # manual smoke test of the detection pipeline
```

## References
1. KoDF: https://deepbrainai-research.github.io/kodf/
2. FaceForensics++ (academic dataset)
3. Microsoft STRIDE threat modeling
4. Sightengine: https://sightengine.com/docs/synthetic-media-detection
