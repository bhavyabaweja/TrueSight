# TrueSight

TrueSight is a media authenticity toolkit that combines invisible watermarking with AI-based deepfake detection for images and video. It provides a FastAPI backend and a lightweight web frontend for watermarking media, verifying watermarks, and analyzing uploads for signs of AI manipulation.

## Features

- **Watermarking** — embed and verify invisible, cryptographically signed watermarks in images and videos (`backend/watermarking.py`)
- **Deepfake Detection** — analyze images and video frames for deepfake indicators using cloud APIs (Hive AI, Sightengine) with a local frequency/color-analysis fallback (`backend/deepfake_detection.py`, `backend/deepfake_detection_api.py`)
- **Suspicious Region Highlighting** — heatmap overlays showing which regions of an image triggered detection
- **Web Frontend** — simple HTML/JS interface for uploading and reviewing results (`frontend/`)

See [DEEPFAKE_DETECTION_README.md](DEEPFAKE_DETECTION_README.md) for detailed API docs and detection methodology, and [STRIDE_THREAT_MODEL.md](STRIDE_THREAT_MODEL.md) for the security threat model.

## Project Structure

```
backend/
  main.py                    # FastAPI app and route definitions
  watermarking.py            # Watermark embedding/verification
  deepfake_detection.py      # Local heuristic deepfake detection
  deepfake_detection_api.py  # Cloud API-based deepfake detection (Hive/Sightengine)
  test_api.py                # API tests
frontend/
  index.html                 # Web UI
requirements.txt             # Python dependencies
```

## Setup

### 1. Install dependencies

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure API keys

Deepfake detection uses external APIs (Hive AI and/or Sightengine). Copy the example env file and fill in your own credentials:

```bash
cp backend/.env.example backend/.env
```

Edit `backend/.env`:

```
API_PROVIDER=sightengine
HIVE_API_KEY=your_hive_api_key
SIGHTENGINE_API_USER=your_sightengine_user_id
SIGHTENGINE_API_SECRET=your_sightengine_api_secret
```

`backend/.env` is gitignored and should never be committed.

### 3. Run the backend

```bash
cd backend
uvicorn main:app --reload
```

The API will be available at `http://localhost:8000`.

### 4. Open the frontend

Open `frontend/index.html` in a browser, or serve it with any static file server.

## API Overview

| Endpoint | Method | Description |
|---|---|---|
| `/watermark/image` | POST | Embed a watermark in an image |
| `/verify/image` | POST | Verify an image's watermark |
| `/watermark/video` | POST | Embed a watermark in a video |
| `/verify/video` | POST | Verify a video's watermark |
| `/detect/image` | POST | Run deepfake detection on an image |
| `/detect/video` | POST | Run deepfake detection on a video |
| `/health` | GET | Health check |

## Security

- API keys are loaded from environment variables (`backend/.env`), never hardcoded.
- See [STRIDE_THREAT_MODEL.md](STRIDE_THREAT_MODEL.md) for the full threat model covering spoofing, tampering, repudiation, information disclosure, denial of service, and elevation of privilege.
