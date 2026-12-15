# TrueSight

TrueSight is a media authenticity toolkit that combines invisible, cryptographically signed watermarking with AI-based deepfake detection for images and video. It provides a FastAPI backend and a lightweight web frontend for watermarking media, verifying watermarks, and estimating whether an upload is AI-generated or manipulated.

## Features

- **Watermarking** — embed and verify invisible Ed25519-signed watermarks (DWT-QIM) in images and videos (`backend/watermarking.py`)
- **Client-side signing** — the web UI generates keys and signs files in the browser (WebCrypto Ed25519); the server only receives the signature and public key, never the private key
- **Deepfake detection** — a fake-probability estimate from a cloud API (Sightengine or Hive) with a weak local frequency-analysis fallback (~60% accuracy); videos are sampled frame by frame (`backend/deepfake_detection_api.py`). The result overlay is a colored border and label, not a map of manipulated regions
- **Safeguards** — upload size limits, per-IP rate limiting, an optional shared API key, restricted CORS, and a debug endpoint that is off by default
- **Web frontend** — simple HTML/JS interface served by the backend (`frontend/`)

See [DEEPFAKE_DETECTION_README.md](DEEPFAKE_DETECTION_README.md) for API details, configuration and known limitations, and [STRIDE_THREAT_MODEL.md](STRIDE_THREAT_MODEL.md) for the security threat model.

## Project Structure

```
backend/
  main.py                    # FastAPI app, routes, limits, auth
  watermarking.py            # Ed25519 signing + DWT-QIM watermark embed/extract
  deepfake_detection_api.py  # Cloud API detection (Sightengine/Hive) + local fallback
  deepfake_detection.py      # Earlier local-model experiment (not used by the app)
  ratelimit.py               # In-memory sliding-window rate limiter
  test_api.py                # Manual smoke script
  tests/                     # Automated pytest suite
  .env.example               # Configuration template
frontend/
  index.html                 # Web UI
requirements.txt             # Runtime dependencies
requirements-dev.txt         # + pytest, httpx
pytest.ini
```

## Setup

### 1. Install dependencies

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Video watermarking also needs the `ffmpeg` executable on your PATH.

### 2. Configure

Copy the example env file and fill in your own credentials:

```bash
cp backend/.env.example backend/.env
```

Without credentials the app still works, using the local fallback detector. All options (API provider, upload limits, rate limits, optional `TRUESIGHT_API_KEY`) are documented in `backend/.env.example` and in [DEEPFAKE_DETECTION_README.md](DEEPFAKE_DETECTION_README.md). `backend/.env` is gitignored and must never be committed.

### 3. Run

```bash
cd backend
python main.py
```

Open `http://localhost:8000` — the backend serves the web UI. API docs are at `http://localhost:8000/docs`.

## API Overview

| Endpoint | Method | Description |
|---|---|---|
| `/watermark/image` | POST | Embed a signature watermark in an image |
| `/verify/image` | POST | Verify an image's watermark against the original and a public key |
| `/watermark/video` | POST | Embed a signature watermark in a video |
| `/verify/video` | POST | Verify a video's watermark |
| `/detect/image` | POST | Estimate deepfake probability for an image |
| `/detect/video` | POST | Estimate deepfake probability for a video |
| `/keys/new` | GET | Generate an Ed25519 keypair server-side (fallback for browsers without WebCrypto Ed25519) |
| `/health` | GET | Health check; reports the active detection mode |

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The suite runs in a temporary directory, never calls external APIs, and skips the video test if `ffmpeg` is not installed.

## Security

- API credentials are loaded from environment variables / `backend/.env`, never hardcoded.
- Private keys are never stored; with client-side signing they never leave the browser.
- Not production-ready as shipped: authentication is an optional single shared key, rate limiting is in-memory, HTTPS must be provided by a reverse proxy, and stored media is unencrypted. See [STRIDE_THREAT_MODEL.md](STRIDE_THREAT_MODEL.md) for the full analysis.
