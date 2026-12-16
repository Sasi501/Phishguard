"""Regression tests: /api/analyze-vision/ must reject non-image bytes with 4xx,
not 500. REVIEW 1 defect D1 — _validate_image checked content-type and size but
never verified the payload actually decodes as an image.
"""

import struct
import sys
import zlib
from pathlib import Path

import pytest

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

from fastapi.testclient import TestClient


@pytest.fixture
def client():
    from main import app
    return TestClient(app)


def _png_1x1() -> bytes:
    sig = b'\x89PNG\r\n\x1a\n'

    def chunk(tag: bytes, data: bytes) -> bytes:
        c = tag + data
        return struct.pack('>I', len(data)) + c + struct.pack('>I', zlib.crc32(c) & 0xFFFFFFFF)

    ihdr = chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 6, 0, 0, 0))
    idat = chunk(b'IDAT', zlib.compress(b'\x00\x00\x00\x00\x00'))
    return sig + ihdr + idat + chunk(b'IEND', b'')


def _post(client, data: bytes, filename='x.png', ctype='image/png'):
    return client.post(
        '/api/analyze-vision/',
        files={'image': (filename, data, ctype)},
    )


def test_garbage_bytes_rejected_400(client):
    r = _post(client, b'this is not an image at all')
    assert r.status_code == 400
    assert 'image' in r.json()['detail'].lower()


def test_empty_file_rejected_400(client):
    r = _post(client, b'')
    assert r.status_code == 400


def test_truncated_png_rejected_400(client):
    png = _png_1x1()
    r = _post(client, png[: len(png) // 2])
    assert r.status_code == 400


def test_valid_png_not_400(client):
    """A decodable image must pass validation (engine result or downstream
    error is acceptable — but never the validation 400)."""
    r = _post(client, _png_1x1())
    assert r.status_code != 400


def test_ensemble_image_garbage_rejected_400(client):
    """Same validator guards /api/analyze-ensemble/ image uploads."""
    r = client.post(
        '/api/analyze-ensemble/',
        data={'url': 'https://example.com'},
        files={'image': ('x.png', b'garbage', 'image/png')},
    )
    assert r.status_code == 400
