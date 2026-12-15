<div align="center">

<img src="docs/screenshots/hero.png" alt="TrueSight" width="100%">

# TrueSight

**Prove that media is authentic — and estimate whether it was AI-generated.**

Cryptographically signed watermarking for images and video, plus deepfake detection, in a FastAPI backend with a browser UI.

[![CI](https://github.com/bhavyabaweja/TrueSight/actions/workflows/ci.yml/badge.svg)](https://github.com/bhavyabaweja/TrueSight/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Ed25519](https://img.shields.io/badge/signatures-Ed25519-6366f1)
![Tests](https://img.shields.io/badge/tests-35-brightgreen)

</div>

---

## What it does

| | |
|---|---|
| 🔐 **Sign & watermark** | Sign a file with an Ed25519 key and hide the signature inside the image (or video frames) using DWT-QIM wavelet watermarking. |
| ✅ **Verify authenticity** | Recover the hidden signature and check it against the original file and a public key. A wrong key or a different original fails verification. |
| 🔍 **Detect deepfakes** | Get a fake-probability estimate from a cloud detection API (Sightengine or Hive), with a local frequency-analysis fallback. Videos are sampled frame by frame. |
| 🛡️ **Safe by default** | Signing happens **in the browser**, so private keys never reach the server. Upload limits, rate limiting, optional API-key auth, restricted CORS. |

## Screenshots

<table>
  <tr>
    <td align="center" width="33%"><b>Watermark</b><br><sub>Keys generated and signed in the browser</sub></td>
    <td align="center" width="33%"><b>Verify</b><br><sub>Signature checked against the original</sub></td>
    <td align="center" width="33%"><b>Detect</b><br><sub>Live Sightengine result</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/watermark.png" alt="Watermark card after a successful run"></td>
    <td><img src="docs/screenshots/verify.png" alt="Verify card showing a successful verification"></td>
    <td><img src="docs/screenshots/detection.png" alt="Detection card showing an authentic result"></td>
  </tr>
</table>

## How it works

```mermaid
sequenceDiagram
    participant B as Browser (WebCrypto)
    participant S as FastAPI server
    B->>B: Generate Ed25519 keypair
    B->>B: Sign SHA-256 of the original file
    B->>S: file + signature + public key
    S->>S: Check the signature matches the file
    S->>S: Embed the 512-bit signature into wavelet coefficients (DWT-QIM)
    S-->>B: Watermarked image / video
    Note over B,S: Later: upload watermarked file + original + public key
    S->>S: Extract hidden bits, verify against SHA-256 of the original
    S-->>B: verified: true / false
```

- **The private key never leaves the browser.** The server only ever sees the signature and the public key, and verifies the signature before embedding it. (A legacy server-side signing path remains for browsers without Ed25519 WebCrypto support.)
- **Detection** sends the image to the configured cloud API, caches the result by image hash, and falls back to a simple FFT-based heuristic (~60 % accuracy, clearly flagged in the UI) if no credentials are set or the API fails.
- **Video** is split into frames with FFmpeg; every *n*-th frame is watermarked and the video is re-encoded.

## Quick start

```bash
git clone https://github.com/bhavyabaweja/TrueSight.git
cd TrueSight

python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

cd backend
python main.py                    # http://localhost:8000
```

Open <http://localhost:8000> for the UI or <http://localhost:8000/docs> for the interactive API docs.

- **Cloud detection (optional):** `cp backend/.env.example backend/.env` and add your Sightengine or Hive credentials. Without them the app still works using the local fallback.
- **Video support:** install [FFmpeg](https://ffmpeg.org/download.html) and make sure `ffmpeg` is on your `PATH`.

## API

| Endpoint | Method | Description |
|---|---|---|
| `/watermark/image` · `/watermark/video` | POST | Embed a signature watermark; returns the watermarked file |
| `/verify/image` · `/verify/video` | POST | Verify against the original file and a public key |
| `/detect/image` · `/detect/video` | POST | Estimate the probability that the media is AI-generated |
| `/keys/new` | GET | Server-side keypair (fallback for older browsers) |
| `/health` | GET | Health check; reports cloud vs. local detection mode |

Full request/response details and every configuration option: [docs/API_AND_CONFIGURATION.md](docs/API_AND_CONFIGURATION.md).

## Security

Treated as a first-class concern, not an afterthought:

- API credentials come from environment variables / `backend/.env` — nothing is hardcoded (a test enforces this).
- Private keys are never stored; with browser signing they are never even transmitted.
- Per-IP rate limiting (HTTP 429), upload size limits (HTTP 413), caps on frame counts, optional shared API key with constant-time comparison, CORS limited to localhost by default, debug endpoint off by default.
- A written [STRIDE threat model](docs/THREAT_MODEL.md) that marks each mitigation as implemented, partial or missing — based on what the code really does.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

35 tests cover signing round trips, forged and malformed signatures, key handling, upload and frame limits, authentication, rate limiting, CORS, the detection fallback, and an end-to-end video watermark/verify run (skipped automatically if FFmpeg is not installed). They run against a temporary directory and never call external APIs. CI runs the suite on every push and pull request.

## Project structure

```
backend/
  main.py                    FastAPI app: routes, limits, auth, middleware
  watermarking.py            Ed25519 signing + DWT-QIM embed/extract (images, video)
  deepfake_detection_api.py  Cloud detection (Sightengine / Hive) + local fallback
  ratelimit.py               In-memory sliding-window rate limiter
  smoke_test_detection.py    Manual smoke script for the detection pipeline
  experimental/              Earlier local-model detector (not used by the app)
  tests/                     pytest suite
frontend/index.html          Single-page UI (vanilla JS, WebCrypto)
docs/                        API reference, threat model, screenshots
```

## Limitations

This is an academic prototype, and it is honest about it:

- Detection quality depends on the third-party API; the local fallback is weak, and the overlay is a coloured label — it does **not** localise manipulated regions.
- Verification needs the **original** file, because the signature covers the original's SHA-256.
- Watermark robustness against heavy compression, resizing or cropping has not been evaluated.
- Authentication is a single optional shared key; rate limiting is in-memory (per process); HTTPS must come from a reverse proxy; stored media is unencrypted.

## Roadmap

- Evaluate and improve watermark robustness (JPEG, resize, crop) and add error-correcting codes
- Localise manipulated regions with a local CNN and visual explanations
- Temporal-consistency analysis for video
- Per-user accounts, shared rate limiting, Docker image

## Tech stack

Python · FastAPI · Uvicorn · OpenCV · NumPy · PyWavelets · PyNaCl (Ed25519) · FFmpeg · WebCrypto · vanilla JavaScript · pytest · GitHub Actions · Sightengine / Hive APIs

## Credits

Academic project at **MIT Manipal** (Computer and Communication Engineering), built by Bhavya, Aanyaa and Mayurika.
