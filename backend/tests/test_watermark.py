import hashlib
import json
from pathlib import Path

from nacl.encoding import HexEncoder
from nacl.signing import SigningKey

from conftest import make_png


def _client_side_signature(sk: SigningKey, content: bytes) -> str:
    """What the browser does: Ed25519-sign SHA-256(file)."""
    return sk.sign(hashlib.sha256(content).digest()).signature.hex()


def _verify(client, watermarked: bytes, original: bytes, public_key_hex: str):
    return client.post(
        "/verify/image",
        files={
            "file": ("wm.png", watermarked, "image/png"),
            "original_file": ("orig.png", original, "image/png"),
        },
        data={"public_key_hex": public_key_hex},
    )


def test_server_side_signing_roundtrip(client, png_bytes):
    keys = client.get("/keys/new").json()
    r = client.post(
        "/watermark/image",
        files={"file": ("roundtrip_server.png", png_bytes, "image/png")},
        data={"private_key_hex": keys["private_key_hex"]},
    )
    assert r.status_code == 200
    assert r.headers["x-public-key"] == keys["public_key_hex"]

    v = _verify(client, r.content, png_bytes, keys["public_key_hex"])
    assert v.status_code == 200
    assert v.json()["verified"] is True


def test_client_side_signing_roundtrip(client, png_bytes):
    sk = SigningKey.generate()
    pub = sk.verify_key.encode(encoder=HexEncoder).decode()
    r = client.post(
        "/watermark/image",
        files={"file": ("roundtrip_client.png", png_bytes, "image/png")},
        data={"signature_hex": _client_side_signature(sk, png_bytes), "public_key_hex": pub},
    )
    assert r.status_code == 200
    assert r.headers["x-public-key"] == pub

    v = _verify(client, r.content, png_bytes, pub)
    assert v.json()["verified"] is True


def test_private_key_is_never_stored(client, png_bytes):
    keys = client.get("/keys/new").json()
    client.post(
        "/watermark/image",
        files={"file": ("nokey.png", png_bytes, "image/png")},
        data={"private_key_hex": keys["private_key_hex"]},
    )
    meta = json.loads(Path("storage/watermarked_nokey.json").read_text())
    assert "private_key_hex" not in meta
    assert keys["private_key_hex"] not in json.dumps(meta)
    assert meta["public_key_hex"] == keys["public_key_hex"]


def test_client_signature_over_wrong_file_is_rejected(client, png_bytes):
    sk = SigningKey.generate()
    pub = sk.verify_key.encode(encoder=HexEncoder).decode()
    other = make_png(seed=99)
    r = client.post(
        "/watermark/image",
        files={"file": ("x.png", png_bytes, "image/png")},
        data={"signature_hex": _client_side_signature(sk, other), "public_key_hex": pub},
    )
    assert r.status_code == 400
    assert "does not match" in r.json()["error"]


def test_malformed_signature_fields_are_rejected(client, png_bytes):
    files = {"file": ("x.png", png_bytes, "image/png")}
    pub = SigningKey.generate().verify_key.encode(encoder=HexEncoder).decode()

    r = client.post("/watermark/image", files=files, data={"signature_hex": "abcd", "public_key_hex": pub})
    assert r.status_code == 400 and "128 hex" in r.json()["error"]

    r = client.post("/watermark/image", files=files, data={"signature_hex": "a" * 128})
    assert r.status_code == 400 and "both" in r.json()["error"]

    r = client.post("/watermark/image", files=files, data={"signature_hex": "a" * 128, "public_key_hex": "zz"})
    assert r.status_code == 400 and "64 hex" in r.json()["error"]


def test_invalid_private_key_is_rejected(client, png_bytes):
    r = client.post(
        "/watermark/image",
        files={"file": ("x.png", png_bytes, "image/png")},
        data={"private_key_hex": "not-a-key"},
    )
    assert r.status_code == 400
    assert "Invalid private key" in r.json()["error"]


def test_verify_with_wrong_public_key_fails(client, png_bytes):
    keys = client.get("/keys/new").json()
    other = client.get("/keys/new").json()
    wm = client.post(
        "/watermark/image",
        files={"file": ("wrongkey.png", png_bytes, "image/png")},
        data={"private_key_hex": keys["private_key_hex"]},
    ).content
    assert _verify(client, wm, png_bytes, other["public_key_hex"]).json()["verified"] is False


def test_verify_with_wrong_original_fails(client, png_bytes):
    keys = client.get("/keys/new").json()
    wm = client.post(
        "/watermark/image",
        files={"file": ("wrongorig.png", png_bytes, "image/png")},
        data={"private_key_hex": keys["private_key_hex"]},
    ).content
    assert _verify(client, wm, make_png(seed=7), keys["public_key_hex"]).json()["verified"] is False


def test_verify_requires_original(client, png_bytes):
    keys = client.get("/keys/new").json()
    r = client.post(
        "/verify/image",
        files={"file": ("wm.png", png_bytes, "image/png")},
        data={"public_key_hex": keys["public_key_hex"]},
    )
    assert r.status_code == 400


def test_unsupported_extension_is_rejected(client):
    r = client.post("/watermark/image", files={"file": ("evil.exe", b"MZ", "application/octet-stream")})
    assert r.status_code == 400
    r = client.post("/watermark/video", files={"file": ("clip.gif", b"GIF", "image/gif")})
    assert r.status_code == 400


def test_undecodable_image_is_rejected(client):
    r = client.post("/watermark/image", files={"file": ("broken.png", b"not an image", "image/png")})
    assert r.status_code == 400
    assert "decode" in r.json()["error"].lower()
