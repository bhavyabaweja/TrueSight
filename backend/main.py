import sys
import re
import hmac

# Emoji in log output must not crash on Windows when stdout is redirected (cp1252).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

from fastapi import FastAPI, File, UploadFile, Form
from fastapi.responses import JSONResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
import uvicorn
import os
from pathlib import Path
import cv2
import numpy as np
import json
import hashlib
import tempfile
import ffmpeg

from watermarking import (
    generate_keypair_hex, sign_bytes_ed25519, verify_bytes_ed25519,
    embed_watermark_image, extract_watermark_image,
    bits_to_bytes, embed_watermark_video_bytes, extract_watermark_from_video_bytes
)
from ratelimit import SlidingWindowLimiter

# IMPORTANT: Using API-based detection (90-95% accuracy)
from deepfake_detection_api import (
    detect_deepfake_image, detect_deepfake_video_bytes, detection_status
)

app = FastAPI(title="TrueSight - Watermark, Verify & Deepfake Detection")

# -----------------------
# Rate limiting (per client IP, in-memory; see ratelimit.py for caveats)
# -----------------------
# Heavy endpoints (watermark / verify / detect) get a tighter limit than cheap ones.
# Set a value to 0 to disable that limit.
RATE_LIMIT_HEAVY_PER_MIN = int(os.getenv("RATE_LIMIT_HEAVY_PER_MIN", "20"))
RATE_LIMIT_LIGHT_PER_MIN = int(os.getenv("RATE_LIMIT_LIGHT_PER_MIN", "60"))
HEAVY_PREFIXES = ("/watermark/", "/verify/", "/detect/", "/debug_simple")
LIGHT_PREFIXES = ("/keys/",)

heavy_limiter = SlidingWindowLimiter(RATE_LIMIT_HEAVY_PER_MIN)
light_limiter = SlidingWindowLimiter(RATE_LIMIT_LIGHT_PER_MIN)


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path
        if path.startswith(HEAVY_PREFIXES):
            limiter = heavy_limiter
        elif path.startswith(LIGHT_PREFIXES):
            limiter = light_limiter
        else:
            return await call_next(request)  # frontend, /health, /docs are not limited

        # request.client is the direct peer. X-Forwarded-For is deliberately not
        # trusted (clients can spoof it); behind a reverse proxy, rate limit there
        # or configure uvicorn's --proxy-headers / --forwarded-allow-ips.
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = limiter.check(f"{client_ip}:{'heavy' if limiter is heavy_limiter else 'light'}")
        if not allowed:
            wait = max(1, int(retry_after + 0.999))
            return JSONResponse(
                {"error": f"Too many requests. Try again in {wait} seconds."},
                status_code=429,
                headers={"Retry-After": str(wait)},
            )
        return await call_next(request)


# -----------------------
# Optional API-key authentication
# -----------------------
# Set TRUESIGHT_API_KEY to require an `X-API-Key` header on every API call.
# The frontend page itself, /health and the interactive docs stay open so the
# browser UI can load and ask the user for the key. Unset = no authentication.
API_KEY = os.getenv("TRUESIGHT_API_KEY", "")
AUTH_EXEMPT_PATHS = ("/", "/health", "/docs", "/redoc", "/openapi.json")


class ApiKeyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if not API_KEY or request.method == "OPTIONS" or request.url.path in AUTH_EXEMPT_PATHS:
            return await call_next(request)
        supplied = request.headers.get("x-api-key", "")
        if not hmac.compare_digest(supplied.encode(), API_KEY.encode()):
            return JSONResponse(
                {"error": "Missing or invalid API key."},
                status_code=401,
                headers={"WWW-Authenticate": "ApiKey"},
            )
        return await call_next(request)


# Middleware order (last added = outermost): CORS -> rate limit -> API key -> app.
# Rate limiting sits outside authentication so failed key guesses are throttled too.
app.add_middleware(ApiKeyMiddleware)

# Added BEFORE CORS so CORS ends up outermost and 429 responses carry CORS headers.
app.add_middleware(RateLimitMiddleware)

# The bundled frontend is served by this app (same origin), so CORS only matters
# for external clients. Override with a comma-separated ALLOWED_ORIGINS if needed.
ALLOWED_ORIGINS = [
    o.strip() for o in os.getenv(
        "ALLOWED_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000"
    ).split(",") if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

STORAGE = Path("storage")
STORAGE.mkdir(exist_ok=True)

# -----------------------
# Upload / resource limits (override via environment variables)
# -----------------------
MAX_IMAGE_BYTES = int(float(os.getenv("MAX_IMAGE_MB", "25")) * 1024 * 1024)
MAX_VIDEO_BYTES = int(float(os.getenv("MAX_VIDEO_MB", "200")) * 1024 * 1024)
MAX_FRAMES_TO_CHECK = int(os.getenv("MAX_FRAMES_TO_CHECK", "30"))
MAX_FRAME_STRIDE = 1000


class UploadTooLarge(Exception):
    def __init__(self, limit_bytes: int):
        self.limit_bytes = limit_bytes


@app.exception_handler(UploadTooLarge)
async def upload_too_large_handler(request, exc: UploadTooLarge):
    return JSONResponse(
        {"error": f"File too large. Maximum allowed size is {f'{exc.limit_bytes / (1024 * 1024):.2f}'.rstrip('0').rstrip('.')} MB."},
        status_code=413,
    )


async def read_limited(upload: UploadFile, limit_bytes: int) -> bytes:
    """Read an upload in chunks, aborting as soon as it exceeds limit_bytes."""
    chunks, total = [], 0
    while True:
        chunk = await upload.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit_bytes:
            raise UploadTooLarge(limit_bytes)
        chunks.append(chunk)
    return b"".join(chunks)


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


_HEX_SIGNATURE = re.compile(r"^[0-9a-fA-F]{128}$")   # Ed25519 signature: 64 bytes
_HEX_PUBLIC_KEY = re.compile(r"^[0-9a-fA-F]{64}$")   # Ed25519 public key: 32 bytes


def resolve_signature(content: bytes, private_key_hex, signature_hex, public_key_hex):
    """Work out which signature to embed. Returns (signature_bytes, public_key_hex).

    Preferred (client-side signing): the browser signs SHA-256(file) and sends
    `signature_hex` + `public_key_hex`. The server checks the signature against the
    uploaded file but never sees a private key.
    Legacy: `private_key_hex` is sent and the server signs. The key is used in memory
    only and never stored.
    Neither: a throwaway keypair is generated.

    Raises ValueError with a user-facing message on invalid input.
    """
    sig = (signature_hex or "").strip()
    pub = (public_key_hex or "").strip()
    if sig or pub:
        if not (sig and pub):
            raise ValueError("Client-side signing requires both signature_hex and public_key_hex.")
        if not _HEX_SIGNATURE.match(sig):
            raise ValueError("signature_hex must be 128 hex characters (a 64-byte Ed25519 signature).")
        if not _HEX_PUBLIC_KEY.match(pub):
            raise ValueError("public_key_hex must be 64 hex characters (a 32-byte Ed25519 public key).")
        sig_bytes = bytes.fromhex(sig)
        try:
            ok = verify_bytes_ed25519(pub.lower(), content, sig_bytes)
        except Exception:
            ok = False
        if not ok:
            raise ValueError("The signature does not match the uploaded file and public key.")
        return sig_bytes, pub.lower()

    if private_key_hex and private_key_hex.strip():
        priv = private_key_hex.strip()
        try:
            from nacl.signing import SigningKey
            from nacl.encoding import HexEncoder
            sk = SigningKey(priv.encode(), encoder=HexEncoder)
            pub_hex = sk.verify_key.encode(encoder=HexEncoder).decode()
        except Exception as e:
            raise ValueError(f"Invalid private key: {e}")
        return sign_bytes_ed25519(priv, content), pub_hex

    priv, pub_hex = generate_keypair_hex()
    return sign_bytes_ed25519(priv, content), pub_hex

# 🔧 IMPROVED PARAMETERS - More robust watermarking
DEFAULT_MAX_BITS = 512  # Ed25519 signature = 64 bytes = 512 bits
DEFAULT_QUANT = 64.0    # Larger quantization step = more robust (at the cost of visibility)
DEFAULT_SEED = 42


@app.get("/keys/new")
def new_keys():
    sk, vk = generate_keypair_hex()
    return {"private_key_hex": sk, "public_key_hex": vk}


@app.post("/watermark/image")
async def watermark_file(
    file: UploadFile = File(...), 
    private_key_hex: str = Form(None),
    signature_hex: str = Form(None),
    public_key_hex: str = Form(None)
):
    content = await read_limited(file, MAX_IMAGE_BYTES)
    original_name = file.filename or "uploaded"
    ext = Path(original_name).suffix.lower()

    if ext not in [".png", ".jpg", ".jpeg", ".bmp"]:
        return JSONResponse(
            {"error": "Only images are supported (.png, .jpg, .jpeg, .bmp)"}, 
            status_code=400
        )

    try:
        signature, pub = resolve_signature(content, private_key_hex, signature_hex, public_key_hex)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)

    nparr = np.frombuffer(content, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
    
    if img is None:
        return JSONResponse(
            {"error": "Failed to decode image"}, 
            status_code=400
        )

    # `signature` covers SHA-256 of the ORIGINAL image bytes (see resolve_signature)
    
    # Calculate hash for debugging
    original_hash = hashlib.sha256(content).hexdigest()
    
    print(f"🔐 WATERMARKING DEBUG:")
    print(f"   Original filename: {original_name}")
    print(f"   Original size: {len(content)} bytes")
    print(f"   Original SHA256: {original_hash}")
    print(f"   Signature: {signature.hex()}")
    print(f"   Public key: {pub}")
    print(f"   Using parameters: max_bits={DEFAULT_MAX_BITS}, quant={DEFAULT_QUANT}")
    
    try:
        wm = embed_watermark_image(
            img, 
            signature, 
            max_bits=DEFAULT_MAX_BITS, 
            quant=DEFAULT_QUANT, 
            seed=DEFAULT_SEED
        )
    except Exception as e:
        return JSONResponse(
            {"error": f"Watermarking failed: {str(e)}"}, 
            status_code=500
        )

    success, buf = cv2.imencode('.png', wm, [cv2.IMWRITE_PNG_COMPRESSION, 0])
    if not success:
        return JSONResponse(
            {"error": "Failed to encode watermarked image"}, 
            status_code=500
        )

    out_bytes = buf.tobytes()
    out_name = STORAGE / f"watermarked_{Path(original_name).stem}.png"
    out_name.write_bytes(out_bytes)
    
    # Save metadata including original hash
    metadata = {
        "original_filename": original_name,
        "original_hash_sha256": original_hash,
        "public_key_hex": pub,
        # NOTE: the private key is deliberately never persisted server-side.
        "signature_hex": signature.hex(),
        "watermarked_filename": out_name.name,
        "watermark_params": {
            "max_bits": DEFAULT_MAX_BITS,
            "quant": DEFAULT_QUANT,
            "seed": DEFAULT_SEED
        }
    }
    meta_path = STORAGE / f"watermarked_{Path(original_name).stem}.json"
    meta_path.write_text(json.dumps(metadata, indent=2))

    return FileResponse(
        out_name, 
        media_type="image/png", 
        filename=f"watermarked_{Path(original_name).stem}.png",
        headers={
            "X-Public-Key": pub,
        }
    )


@app.post("/verify/image")
async def verify_file(
    file: UploadFile = File(...), 
    public_key_hex: str = Form(...),
    original_file: UploadFile = File(None)
):
    watermarked_content = await read_limited(file, MAX_IMAGE_BYTES)
    original_name = file.filename or "uploaded"
    ext = Path(original_name).suffix.lower()

    if ext not in [".png", ".jpg", ".jpeg", ".bmp"]:
        return JSONResponse(
            {"error": "Only images are supported"}, 
            status_code=400
        )

    nparr = np.frombuffer(watermarked_content, np.uint8)
    wm_img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
    
    if wm_img is None:
        return JSONResponse(
            {"error": "Failed to decode watermarked image"}, 
            status_code=400
        )

    try:
        # Extract watermark bits from watermarked image
        bits = extract_watermark_image(
            wm_img, 
            payload_bits=DEFAULT_MAX_BITS, 
            quant=DEFAULT_QUANT, 
            seed=DEFAULT_SEED
        )
        extracted_signature = bits_to_bytes(bits)
        
        # Get original image content
        if original_file:
            original_content = await read_limited(original_file, MAX_IMAGE_BYTES)
            original_filename = original_file.filename
        else:
            return JSONResponse(
                {"error": "Original image is required for verification"}, 
                status_code=400
            )
        
        # Calculate hashes for debugging
        watermarked_hash = hashlib.sha256(watermarked_content).hexdigest()
        original_hash = hashlib.sha256(original_content).hexdigest()
        
        print(f"\n🔍 VERIFICATION DEBUG:")
        print(f"   Watermarked file: {original_name}")
        print(f"   Watermarked size: {len(watermarked_content)} bytes")
        print(f"   Watermarked SHA256: {watermarked_hash}")
        print(f"   Original file: {original_filename}")
        print(f"   Original size: {len(original_content)} bytes")
        print(f"   Original SHA256: {original_hash}")
        print(f"   Extracted signature: {extracted_signature.hex()}")
        print(f"   Public key: {public_key_hex.strip()}")
        print(f"   Using parameters: max_bits={DEFAULT_MAX_BITS}, quant={DEFAULT_QUANT}")
        
        # Verify signature against original content
        verified = verify_bytes_ed25519(
            public_key_hex.strip(), 
            original_content, 
            extracted_signature
        )
        
        print(f"   ✅ Verification result: {verified}\n")
        
        return {
            "verified": verified,
            "extracted_signature_hex": extracted_signature.hex(),
            "signature_length_bytes": len(extracted_signature),
            "original_hash": original_hash,
            "watermarked_hash": watermarked_hash,
            "debug_info": {
                "original_file": original_filename,
                "original_size": len(original_content),
                "watermarked_file": original_name,
                "watermarked_size": len(watermarked_content),
                "watermark_params_used": {
                    "max_bits": DEFAULT_MAX_BITS,
                    "quant": DEFAULT_QUANT
                }
            }
        }
        
    except Exception as e:
        import traceback
        print(f"❌ VERIFICATION ERROR: {str(e)}")
        print(traceback.format_exc())
        return JSONResponse(
            {"error": f"Verification failed: {str(e)}"}, 
            status_code=500
        )
    

@app.post("/watermark/video")
async def watermark_video(
    file: UploadFile = File(...),
    private_key_hex: str = Form(None),
    signature_hex: str = Form(None),
    public_key_hex: str = Form(None),
    frame_stride: int = Form(10)
):
    """Watermark a video with digital signature"""
    content = await read_limited(file, MAX_VIDEO_BYTES)
    frame_stride = clamp(frame_stride, 1, MAX_FRAME_STRIDE)
    original_name = file.filename or "uploaded"
    ext = Path(original_name).suffix.lower()

    if ext not in [".mp4", ".avi", ".mov", ".mkv", ".webm"]:
        return JSONResponse(
            {"error": "Only videos are supported (.mp4, .avi, .mov, .mkv, .webm)"}, 
            status_code=400
        )

    # Handle key generation/validation
    try:
        signature, pub = resolve_signature(content, private_key_hex, signature_hex, public_key_hex)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)

    # `signature` covers SHA-256 of the ORIGINAL video bytes (see resolve_signature)
    
    print(f"🎬 VIDEO WATERMARKING DEBUG:")
    print(f"   Original filename: {original_name}")
    print(f"   Original size: {len(content)} bytes")
    print(f"   Signature: {signature.hex()}")
    print(f"   Public key: {pub}")
    print(f"   Frame stride: {frame_stride}")
    
    # Embed watermark in video
    try:
        watermarked_video_bytes = embed_watermark_video_bytes(
            content, 
            signature, 
            frames_stride=frame_stride,
            quant=DEFAULT_QUANT,
            seed=DEFAULT_SEED
        )
    except Exception as e:
        return JSONResponse(
            {"error": f"Video watermarking failed: {str(e)}"}, 
            status_code=500
        )

    # Save watermarked video
    out_name = STORAGE / f"watermarked_{Path(original_name).stem}.mp4"
    out_name.write_bytes(watermarked_video_bytes)
    
    # Save metadata
    metadata = {
        "original_filename": original_name,
        "public_key_hex": pub,
        "signature_hex": signature.hex(),
        "watermarked_filename": out_name.name,
        "watermark_params": {
            "max_bits": DEFAULT_MAX_BITS,
            "quant": DEFAULT_QUANT,
            "seed": DEFAULT_SEED,
            "frame_stride": frame_stride
        }
    }
    meta_path = STORAGE / f"watermarked_{Path(original_name).stem}.json"
    meta_path.write_text(json.dumps(metadata, indent=2))

    return FileResponse(
        out_name,
        media_type="video/mp4",
        filename=f"watermarked_{Path(original_name).stem}.mp4"
    )


@app.post("/verify/video")
async def verify_video(
    file: UploadFile = File(...),
    public_key_hex: str = Form(...),
    original_file: UploadFile = File(...),
    frames_to_check: int = Form(5)
):
    """Verify watermark in a video"""
    watermarked_content = await read_limited(file, MAX_VIDEO_BYTES)
    original_content = await read_limited(original_file, MAX_VIDEO_BYTES)
    frames_to_check = clamp(frames_to_check, 1, MAX_FRAMES_TO_CHECK)
    
    original_name = file.filename or "uploaded"
    original_filename = original_file.filename or "original"

    # Extract from multiple frames
    try:
        extracted_bits_list = extract_watermark_from_video_bytes(
            watermarked_content,
            frames_to_check=frames_to_check,
            payload_bits=DEFAULT_MAX_BITS,
            quant=DEFAULT_QUANT,
            seed=DEFAULT_SEED
        )
    except Exception as e:
        return JSONResponse(
            {"error": f"Video extraction failed: {str(e)}"}, 
            status_code=500
        )

    print(f"🎬 VIDEO VERIFICATION DEBUG:")
    print(f"   Watermarked file: {original_name}")
    print(f"   Original file: {original_filename}")
    print(f"   Frames to check: {frames_to_check}")
    print(f"   Frames processed: {len(extracted_bits_list)}")
    print(f"   Public key: {public_key_hex.strip()}")

    # Try each extracted signature from different frames
    public_key_hex = public_key_hex.strip()
    verified = False
    best_signature = None
    
    for i, bits in enumerate(extracted_bits_list):
        extracted_signature = bits_to_bytes(bits)
        if verify_bytes_ed25519(public_key_hex, original_content, extracted_signature):
            verified = True
            best_signature = extracted_signature
            print(f"   ✅ Frame {i+1}: Verification SUCCESS")
            break
        else:
            print(f"   ❌ Frame {i+1}: Verification failed")

    print(f"   🎯 Final verification result: {verified}")

    return {
        "verified": verified,
        "extracted_signature": best_signature.hex() if best_signature else None,
        "frames_checked": len(extracted_bits_list),
        "total_frames_processed": len(extracted_bits_list)
    }


@app.get("/")
def root():
    file_path = os.path.join(
        os.path.dirname(os.path.dirname(__file__)), 
        "frontend", 
        "index.html"
    )
    if not os.path.exists(file_path):
        file_path = os.path.join(os.path.dirname(__file__), "..", "frontend", "index.html")
        if not os.path.exists(file_path):
            return JSONResponse(
                {"error": f"Frontend not found at {file_path}"}, 
                status_code=404
            )
    # Add cache control headers to prevent caching
    response = FileResponse(file_path)
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "TrueSight Watermarking API",
        "detection": detection_status(),
        "auth_required": bool(API_KEY),
    }


@app.post("/debug_simple")
async def debug_simple(
    original_file: UploadFile = File(...),
    private_key_hex: str = Form(None)
):
    """Simple debug - watermark and verify without saving.

    Disabled unless ENABLE_DEBUG_ENDPOINTS=1, because it accepts private keys
    and echoes signatures back.
    """
    if os.getenv("ENABLE_DEBUG_ENDPOINTS") != "1":
        return JSONResponse({"error": "Not found"}, status_code=404)

    original_content = await read_limited(original_file, MAX_IMAGE_BYTES)
    
    # Use provided key or generate
    if private_key_hex:
        priv = private_key_hex
    else:
        priv, _ = generate_keypair_hex()
    
    # Create signature from original
    signature = sign_bytes_ed25519(priv, original_content)
    print(f"🔐 Original signature: {signature.hex()}")
    
    # Convert to image
    nparr = np.frombuffer(original_content, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
    
    if img is None:
        return JSONResponse({"error": "Failed to decode image"}, status_code=400)
    
    print(f"🔧 Using improved parameters: max_bits={DEFAULT_MAX_BITS}, quant={DEFAULT_QUANT}")
    
    # Embed watermark
    wm_img = embed_watermark_image(img, signature, DEFAULT_MAX_BITS, DEFAULT_QUANT, DEFAULT_SEED)
    
    # Immediately extract from the same image in memory
    bits = extract_watermark_image(wm_img, DEFAULT_MAX_BITS, DEFAULT_QUANT, DEFAULT_SEED)
    extracted = bits_to_bytes(bits)
    print(f"🔍 Extracted signature: {extracted.hex()}")
    
    # Compare
    match = signature == extracted
    print(f"✅ Signatures match: {match}")
    print(f"📏 Original length: {len(signature)}, Extracted: {len(extracted)}")
    
    return {
        "signatures_match": match,
        "original_length": len(signature),
        "extracted_length": len(extracted),
        "original_sig": signature.hex(),
        "extracted_sig": extracted.hex(),
        "parameters_used": {
            "max_bits": DEFAULT_MAX_BITS,
            "quant": DEFAULT_QUANT,
            "seed": DEFAULT_SEED
        }
    }


# -----------------------
# Deepfake Detection Endpoints
# -----------------------

@app.post("/detect/image")
async def detect_deepfake_image_endpoint(
    file: UploadFile = File(...)
):
    """Detect deepfakes in an image - Using Cloud API (90-95% accuracy)"""
    content = await read_limited(file, MAX_IMAGE_BYTES)
    original_name = file.filename or "uploaded"
    ext = Path(original_name).suffix.lower()

    if ext not in [".png", ".jpg", ".jpeg", ".bmp", ".tiff", ".webp"]:
        return JSONResponse(
            {"error": "Only images are supported (.png, .jpg, .jpeg, .bmp, .tiff, .webp)"}, 
            status_code=400
        )

    nparr = np.frombuffer(content, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
    
    if img is None:
        return JSONResponse(
            {"error": "Failed to decode image"}, 
            status_code=400
        )

    try:
        result = detect_deepfake_image(img)
        
        # Check if error occurred
        if "error" in result:
            return JSONResponse(
                {"error": result["error"]}, 
                status_code=500
            )
        
        # Encode heatmap overlay as base64 for response
        import base64
        success, buf = cv2.imencode('.png', result['heatmap_overlay'], [cv2.IMWRITE_PNG_COMPRESSION, 9])
        if success:
            heatmap_base64 = base64.b64encode(buf.tobytes()).decode('utf-8')
        else:
            heatmap_base64 = None
        
        # Save analysis result
        analysis_path = STORAGE / f"deepfake_analysis_{Path(original_name).stem}.json"
        analysis_data = {
            "filename": original_name,
            "is_fake": result['is_fake'],
            "fake_probability": result['fake_probability'],
            "method": result.get('method', 'unknown'),
            "provider": result.get('provider', 'unknown'),
            "from_cache": result.get('from_cache', False),
            "processing_time": result.get('processing_time', 0)
        }
        analysis_path.write_text(json.dumps(analysis_data, indent=2))
        
        return {
            "is_fake": result['is_fake'],
            "fake_probability": result['fake_probability'],
            "probability_percentage": round(result['fake_probability'] * 100, 2),
            "confidence": result.get('confidence', result['fake_probability']),
            "method": result.get('method', 'unknown'),
            "provider": result.get('provider', 'Unknown'),
            "from_cache": result.get('from_cache', False),
            "processing_time": result.get('processing_time', 0),
            "heatmap_overlay_base64": heatmap_base64,
            "warning": result.get('warning', None)
        }
        
    except Exception as e:
        import traceback
        print(f"❌ DEEPFAKE DETECTION ERROR: {str(e)}")
        print(traceback.format_exc())
        return JSONResponse(
            {"error": f"Deepfake detection failed: {str(e)}"}, 
            status_code=500
        )


@app.post("/detect/video")
async def detect_deepfake_video_endpoint(
    file: UploadFile = File(...),
    frames_to_check: int = Form(5)
):
    """Detect deepfakes in a video - Using Cloud API (90-95% accuracy)"""
    content = await read_limited(file, MAX_VIDEO_BYTES)
    frames_to_check = clamp(frames_to_check, 1, MAX_FRAMES_TO_CHECK)
    original_name = file.filename or "uploaded"
    ext = Path(original_name).suffix.lower()

    if ext not in [".mp4", ".avi", ".mov", ".mkv", ".webm", ".flv"]:
        return JSONResponse(
            {"error": "Only videos are supported (.mp4, .avi, .mov, .mkv, .webm, .flv)"}, 
            status_code=400
        )

    try:
        result = detect_deepfake_video_bytes(content, frames_to_check=frames_to_check)
        
        # Check if error occurred
        if "error" in result:
            return JSONResponse(
                {"error": result["error"]}, 
                status_code=500
            )
        
        # Save analysis result
        analysis_path = STORAGE / f"deepfake_analysis_{Path(original_name).stem}.json"
        analysis_data = {
            "filename": original_name,
            "is_fake": result['is_fake'],
            "fake_probability": result['fake_probability'],
            "overall_confidence": result.get('overall_confidence', 0.0),
            "frames_analyzed": result.get('frames_analyzed', 0),
            "frame_results": result.get('frame_results', [])
        }
        analysis_path.write_text(json.dumps(analysis_data, indent=2))
        
        return {
            "is_fake": result['is_fake'],
            "fake_probability": result['fake_probability'],
            "probability_percentage": round(result['fake_probability'] * 100, 2),
            "overall_confidence": result.get('overall_confidence', 0.0),
            "frames_analyzed": result.get('frames_analyzed', 0),
            "frame_results": [
                {
                    "frame_number": fr['frame_number'],
                    "fake_probability": fr['fake_probability'],
                    "probability_percentage": round(fr['fake_probability'] * 100, 2),
                    "is_fake": fr['is_fake'],
                    "method": fr.get('method', 'unknown')
                }
                for fr in result.get('frame_results', [])
            ]
        }
        
    except Exception as e:
        import traceback
        print(f"❌ DEEPFAKE VIDEO DETECTION ERROR: {str(e)}")
        print(traceback.format_exc())
        return JSONResponse(
            {"error": f"Deepfake video detection failed: {str(e)}"}, 
            status_code=500
        )


if __name__ == "__main__":
    print("🚀 Starting TrueSight Watermarking Service...")
    print("📝 API docs available at: http://localhost:8000/docs")
    print("🌐 Web interface at: http://localhost:8000/")
    print("🔧 Watermark parameters:")
    print(f"   - MAX_BITS: {DEFAULT_MAX_BITS}")
    print(f"   - QUANT: {DEFAULT_QUANT}")
    print("\n🔍 Deepfake Detection: Cloud API (90-95% accuracy)")
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)