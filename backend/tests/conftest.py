"""
Shared test setup.

`main.py` uses relative `storage/` and `cache/` directories and reads its
configuration from the environment at import time, so we:
  * switch to a throwaway working directory before importing it,
  * force the local detector and strip any real API credentials (no network),
  * disable rate limiting globally (individual tests re-enable it).
"""

import os
import sys
import tempfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

_ORIG_CWD = os.getcwd()
_WORKDIR = tempfile.mkdtemp(prefix="truesight_tests_")
os.chdir(_WORKDIR)
os.environ.update({
    "DEEPFAKE_API_PROVIDER": "local",
    "SIGHTENGINE_API_USER": "",
    "SIGHTENGINE_API_SECRET": "",
    "HIVE_API_KEY": "",
    "TRUESIGHT_API_KEY": "",
    "RATE_LIMIT_HEAVY_PER_MIN": "0",
    "RATE_LIMIT_LIGHT_PER_MIN": "0",
})
os.environ.pop("ENABLE_DEBUG_ENDPOINTS", None)

import cv2  # noqa: E402
import numpy as np  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import main as main_module  # noqa: E402

# Back to the original directory so pytest can resolve `testpaths`; the autouse
# fixture below re-enters the scratch directory while the tests actually run.
os.chdir(_ORIG_CWD)


@pytest.fixture(scope="session", autouse=True)
def _scratch_cwd():
    os.chdir(_WORKDIR)
    yield
    os.chdir(_ORIG_CWD)


@pytest.fixture(scope="session")
def main():
    return main_module


@pytest.fixture(scope="session")
def client():
    with TestClient(main_module.app) as c:
        yield c


@pytest.fixture(autouse=True)
def _reset_limiters(main):
    """Each test starts with empty rate-limit state and limiting disabled."""
    main.heavy_limiter._hits.clear()
    main.light_limiter._hits.clear()
    main.heavy_limiter.max_requests = 0
    main.light_limiter.max_requests = 0
    yield


def make_png(size: int = 256, seed: int = 1) -> bytes:
    """A smooth random image: big enough to hold a 512-bit watermark."""
    rng = np.random.default_rng(seed)
    img = cv2.GaussianBlur(rng.integers(0, 255, (size, size, 3), dtype=np.uint8), (0, 0), 5)
    ok, buf = cv2.imencode(".png", img)
    assert ok
    return buf.tobytes()


@pytest.fixture
def png_bytes():
    return make_png()
