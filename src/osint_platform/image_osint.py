from __future__ import annotations

import hashlib
import json
import re
import shutil
import stat
import subprocess
import warnings
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from PIL import ExifTags, Image, UnidentifiedImageError


DEFAULT_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_PIXELS = 50_000_000
_CASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_FORMAT_EXTENSIONS = {"JPEG": ".jpg", "PNG": ".png", "WEBP": ".webp"}
_EXIF_TAGS = {
    "DateTime",
    "DateTimeOriginal",
    "DateTimeDigitized",
    "SubSecDateTimeOriginal",
    "OffsetTime",
    "OffsetTimeOriginal",
    "CreateDate",
    "ModifyDate",
    "GPSDateTime",
    "GPSLatitude",
    "GPSLongitude",
    "GPSAltitude",
    "GPSImgDirection",
    "Make",
    "Model",
    "LensModel",
    "FocalLength",
    "Orientation",
    "Software",
}


class ImageOsintError(ValueError):
    """A safe, user-facing image analysis failure."""


@dataclass(frozen=True)
class ImageAsset:
    id: str
    case_id: str
    original_name: str
    stored_name: str
    sha256: str
    byte_size: int
    detected_mime: str
    pixel_width: int
    pixel_height: int
    image_format: str
    ingested_at_utc: str
    original_path: str


def ingest_image(
    source: Path,
    evidence_root: Path,
    *,
    case_id: str = "default",
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_pixels: int = DEFAULT_MAX_PIXELS,
) -> ImageAsset:
    if not _CASE_ID.fullmatch(case_id):
        raise ImageOsintError("case-id must contain 1-64 letters, numbers, underscores, or hyphens")
    if max_bytes < 1 or max_pixels < 1:
        raise ImageOsintError("size and pixel limits must be positive")

    try:
        source = source.resolve(strict=True)
    except OSError as error:
        raise ImageOsintError(f"image does not exist: {source}") from error
    if not source.is_file():
        raise ImageOsintError(f"image is not a regular file: {source}")

    evidence_root = evidence_root.resolve()
    asset_id = uuid4().hex
    image_dir = evidence_root / "cases" / case_id / "images" / asset_id
    if not image_dir.resolve().is_relative_to(evidence_root):
        raise ImageOsintError("evidence path escaped the configured data directory")

    image_dir.mkdir(parents=True, exist_ok=False)
    temporary = image_dir / ".ingest.tmp"
    digest = hashlib.sha256()
    byte_size = 0

    try:
        with source.open("rb") as incoming, temporary.open("xb") as preserved:
            while chunk := incoming.read(1024 * 1024):
                byte_size += len(chunk)
                if byte_size > max_bytes:
                    raise ImageOsintError(f"image exceeds the {max_bytes}-byte limit")
                digest.update(chunk)
                preserved.write(chunk)
        if byte_size == 0:
            raise ImageOsintError("image is empty")

        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(temporary) as image:
                    image_format = image.format
                    width, height = image.size
                    image.verify()
        except (UnidentifiedImageError, Image.DecompressionBombError, Image.DecompressionBombWarning, OSError) as error:
            raise ImageOsintError("file is not a safe, decodable image") from error

        if image_format not in _FORMAT_EXTENSIONS:
            raise ImageOsintError("supported image formats are JPEG, PNG, and WebP")
        if width < 1 or height < 1 or width * height > max_pixels:
            raise ImageOsintError(f"image exceeds the {max_pixels}-pixel limit")

        extension = _FORMAT_EXTENSIONS[image_format]
        final_path = image_dir / f"original{extension}"
        temporary.replace(final_path)
        final_path.chmod(stat.S_IREAD)
        mime = "image/jpeg" if image_format == "JPEG" else f"image/{image_format.lower()}"
        return ImageAsset(
            id=asset_id,
            case_id=case_id,
            original_name=source.name,
            stored_name=final_path.name,
            sha256=digest.hexdigest(),
            byte_size=byte_size,
            detected_mime=mime,
            pixel_width=width,
            pixel_height=height,
            image_format=image_format,
            ingested_at_utc=datetime.now(timezone.utc).isoformat(),
            original_path=str(final_path.resolve()),
        )
    except Exception:
        if temporary.exists():
            temporary.chmod(stat.S_IWRITE)
        shutil.rmtree(image_dir, ignore_errors=True)
        raise


def extract_metadata(path: Path) -> dict[str, Any]:
    executable = shutil.which("exiftool") or shutil.which("exiftool.exe")
    if executable:
        try:
            return _extract_exiftool(path, executable)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ImageOsintError) as error:
            fallback = _extract_pillow(path)
            fallback["warnings"].insert(0, f"ExifTool failed; used Pillow fallback: {error}")
            return fallback

    fallback = _extract_pillow(path)
    fallback["warnings"].insert(0, "ExifTool not found; Pillow fallback has limited metadata coverage")
    return fallback


def _extract_exiftool(path: Path, executable: str) -> dict[str, Any]:
    version = subprocess.run(
        [executable, "-ver"], capture_output=True, text=True, timeout=10, check=True
    ).stdout.strip()
    process = subprocess.run(
        [executable, "-json", "-G1", "-n", "-charset", "filename=utf8", str(path)],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    payload = json.loads(process.stdout)
    if not isinstance(payload, list) or not payload or not isinstance(payload[0], dict):
        raise ImageOsintError("ExifTool returned an unexpected response")

    facts = []
    for key, raw_value in payload[0].items():
        namespace, _, tag = key.partition(":")
        if tag in _EXIF_TAGS:
            facts.append(_fact(namespace or "ExifTool", tag, raw_value))
    return {"tool": "ExifTool", "tool_version": version, "facts": facts, "warnings": []}


def _extract_pillow(path: Path) -> dict[str, Any]:
    facts: list[dict[str, Any]] = []
    try:
        with Image.open(path) as image:
            exif = image.getexif()
            for tag_id, raw_value in exif.items():
                tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                if tag in _EXIF_TAGS:
                    facts.append(_fact("EXIF", tag, raw_value))
            try:
                gps = exif.get_ifd(ExifTags.IFD.GPSInfo)
            except (AttributeError, KeyError, TypeError):
                gps = {}
    except OSError as error:
        raise ImageOsintError("preserved image could not be reopened for metadata") from error

    if gps:
        named_gps = {ExifTags.GPSTAGS.get(key, str(key)): value for key, value in gps.items()}
        latitude = _gps_decimal(named_gps.get("GPSLatitude"), named_gps.get("GPSLatitudeRef"), 90)
        longitude = _gps_decimal(named_gps.get("GPSLongitude"), named_gps.get("GPSLongitudeRef"), 180)
        if latitude is not None:
            facts.append(_fact("EXIF", "GPSLatitude", named_gps.get("GPSLatitude"), latitude))
        if longitude is not None:
            facts.append(_fact("EXIF", "GPSLongitude", named_gps.get("GPSLongitude"), longitude))
        for tag in ("GPSAltitude", "GPSImgDirection", "GPSDateStamp", "GPSTimeStamp"):
            if tag in named_gps:
                facts.append(_fact("EXIF", tag, named_gps[tag]))

    return {
        "tool": "Pillow",
        "tool_version": getattr(Image, "__version__", "unknown"),
        "facts": facts,
        "warnings": [],
    }


def _gps_decimal(value: Any, reference: Any, maximum_degrees: int) -> float | None:
    if not isinstance(value, (tuple, list)) or len(value) != 3 or reference is None:
        return None
    try:
        degrees, minutes, seconds = (float(part) for part in value)
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    ref = _json_value(reference)
    if not isinstance(ref, str) or ref.upper() not in {"N", "S", "E", "W"}:
        return None
    if not 0 <= degrees <= maximum_degrees or not 0 <= minutes < 60 or not 0 <= seconds < 60:
        return None
    decimal = degrees + minutes / 60 + seconds / 3600
    return -decimal if ref.upper() in {"S", "W"} else decimal


def _fact(namespace: str, tag: str, raw_value: Any, normalized_value: Any | None = None) -> dict[str, Any]:
    raw_value = _json_value(raw_value)
    return {
        "namespace": namespace,
        "tag": tag,
        "raw_value": raw_value,
        "normalized_value": raw_value if normalized_value is None else _json_value(normalized_value),
        "trust_note": _trust_note(tag),
    }


def _json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00")
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    try:
        return float(value)
    except (TypeError, ValueError, ZeroDivisionError):
        return str(value)


def _trust_note(tag: str) -> str:
    if tag.startswith("GPS"):
        return "embedded location metadata; unverified until corroborated"
    if "Time" in tag or "Date" in tag or tag in {"CreateDate", "ModifyDate"}:
        return "embedded timestamp; timezone and authenticity may be unknown"
    if tag == "Software":
        return "editing software is a clue, not proof of manipulation"
    return "embedded metadata; may be absent, edited, or copied"


def analyze_image(
    source: Path,
    evidence_root: Path,
    *,
    case_id: str = "default",
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_pixels: int = DEFAULT_MAX_PIXELS,
) -> dict[str, Any]:
    asset = ingest_image(
        source,
        evidence_root,
        case_id=case_id,
        max_bytes=max_bytes,
        max_pixels=max_pixels,
    )
    metadata = extract_metadata(Path(asset.original_path))
    facts = metadata["facts"]
    latitude = _valid_coordinate(_first_value(facts, "GPSLatitude"), 90)
    longitude = _valid_coordinate(_first_value(facts, "GPSLongitude"), 180)
    capture_time = _first_value(facts, "GPSDateTime") or _first_value(facts, "SubSecDateTimeOriginal") or _first_value(facts, "DateTimeOriginal")
    offset = _first_value(facts, "OffsetTimeOriginal")

    return {
        "schema_version": 1,
        "status": "complete",
        "asset": asdict(asset),
        "metadata": metadata,
        "observations": {
            "embedded_location": None
            if latitude is None or longitude is None
            else {"latitude": latitude, "longitude": longitude, "status": "unverified_metadata"},
            "capture_time": None
            if capture_time is None
            else {"value": capture_time, "offset": offset, "status": "unverified_metadata"},
        },
        "conclusion": {
            "location_precision": "unknown",
            "time_precision": "unknown",
            "note": "Metadata observations are evidence, not a verified geolocation or capture time.",
        },
    }


def _first_value(facts: list[dict[str, Any]], tag: str) -> Any | None:
    return next((fact["normalized_value"] for fact in facts if fact["tag"] == tag), None)


def _valid_coordinate(value: Any, maximum: int) -> float | None:
    try:
        coordinate = float(value)
    except (TypeError, ValueError):
        return None
    return coordinate if -maximum <= coordinate <= maximum else None
