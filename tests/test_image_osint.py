from __future__ import annotations

import hashlib
import json
import stat
from pathlib import Path

import pytest
from PIL import Image

from osint_platform.cli import main
from osint_platform.image_osint import ImageOsintError, _gps_decimal, analyze_image, ingest_image


def _writable(path: Path) -> None:
    if path.exists():
        path.chmod(stat.S_IWRITE)


def test_ingest_uses_content_type_hash_and_generated_name(tmp_path: Path) -> None:
    source = tmp_path / "misleading-name.txt"
    Image.new("RGB", (4, 3), "red").save(source, format="PNG")

    asset = ingest_image(source, tmp_path / "evidence", case_id="case-1")
    preserved = Path(asset.original_path)
    try:
        assert asset.detected_mime == "image/png"
        assert (asset.pixel_width, asset.pixel_height) == (4, 3)
        assert asset.stored_name == "original.png"
        assert asset.sha256 == hashlib.sha256(source.read_bytes()).hexdigest()
        assert preserved.read_bytes() == source.read_bytes()
        assert source.name not in str(preserved.parent)
    finally:
        _writable(preserved)


def test_invalid_file_is_rejected_and_partial_evidence_is_removed(tmp_path: Path) -> None:
    source = tmp_path / "not-an-image.png"
    source.write_text("not image data", encoding="utf-8")
    evidence = tmp_path / "evidence"

    with pytest.raises(ImageOsintError, match="safe, decodable image"):
        ingest_image(source, evidence)

    assert not list(evidence.rglob(".ingest.tmp"))


def test_gps_conversion_rejects_invalid_ranges() -> None:
    assert _gps_decimal((48, 43, 35.5), "N", 90) == pytest.approx(48.7265278)
    assert _gps_decimal((2, 22, 50.5), "W", 180) == pytest.approx(-2.3806944)
    assert _gps_decimal((91, 0, 0), "N", 90) is None
    assert _gps_decimal((48, 60, 0), "N", 90) is None
    assert _gps_decimal((48, 0, 0), "?", 90) is None


def test_pillow_fallback_reports_timestamp_without_claiming_a_conclusion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "timestamp.jpg"
    exif = Image.Exif()
    exif[36867] = "2025:10:17 13:35:00"
    exif[36881] = "+02:00"
    Image.new("RGB", (8, 6), "white").save(source, exif=exif)
    monkeypatch.setattr("osint_platform.image_osint.shutil.which", lambda _: None)

    result = analyze_image(source, tmp_path / "evidence")
    preserved = Path(result["asset"]["original_path"])
    try:
        assert result["metadata"]["tool"] == "Pillow"
        assert result["observations"]["capture_time"] == {
            "value": "2025:10:17 13:35:00",
            "offset": "+02:00",
            "status": "unverified_metadata",
        }
        assert result["conclusion"]["location_precision"] == "unknown"
        assert result["conclusion"]["time_precision"] == "unknown"
    finally:
        _writable(preserved)


def test_cli_emits_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "photo.webp"
    Image.new("RGB", (5, 5), "blue").save(source)
    evidence = tmp_path / "evidence"

    assert main(["image", "analyze", str(source), "--data-dir", str(evidence)]) == 0
    result = json.loads(capsys.readouterr().out)
    preserved = Path(result["asset"]["original_path"])
    try:
        assert result["status"] == "complete"
        assert result["asset"]["detected_mime"] == "image/webp"
    finally:
        _writable(preserved)
