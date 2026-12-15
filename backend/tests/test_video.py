"""
End-to-end video watermarking. Needs the `ffmpeg` executable (with libx264) on PATH,
so it is skipped automatically where ffmpeg is not installed.
"""

import shutil
import tempfile
from pathlib import Path

import cv2
import numpy as np
import pytest

pytestmark = pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="ffmpeg not installed")


def _make_video(frames: int = 12, size: int = 256) -> bytes:
    path = Path(tempfile.mkdtemp()) / "in.mp4"
    writer = cv2.VideoWriter(str(path), cv2.VideoWriter_fourcc(*"mp4v"), 10, (size, size))
    rng = np.random.default_rng(3)
    base = cv2.GaussianBlur(rng.integers(0, 255, (size, size, 3), dtype=np.uint8), (0, 0), 5)
    for _ in range(frames):
        writer.write(base)
    writer.release()
    return path.read_bytes()


def test_video_watermark_and_verify_roundtrip(client):
    video = _make_video()
    keys = client.get("/keys/new").json()
    wm = client.post(
        "/watermark/video",
        files={"file": ("clip.mp4", video, "video/mp4")},
        data={"private_key_hex": keys["private_key_hex"], "frame_stride": 5},
    )
    assert wm.status_code == 200, wm.text

    ok = client.post(
        "/verify/video",
        files={"file": ("wm.mp4", wm.content, "video/mp4"), "original_file": ("clip.mp4", video, "video/mp4")},
        data={"public_key_hex": keys["public_key_hex"], "frames_to_check": 3},
    )
    assert ok.status_code == 200 and ok.json()["verified"] is True

    other = client.get("/keys/new").json()
    bad = client.post(
        "/verify/video",
        files={"file": ("wm.mp4", wm.content, "video/mp4"), "original_file": ("clip.mp4", video, "video/mp4")},
        data={"public_key_hex": other["public_key_hex"], "frames_to_check": 3},
    )
    assert bad.json()["verified"] is False
