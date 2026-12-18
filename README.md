# OSINT Platform

The first implemented feature is local image evidence extraction. It validates a user-supplied JPEG, PNG, or WebP image, preserves the original under a generated filename, calculates its SHA-256 hash, and reports embedded metadata without claiming that metadata is verified.

## Run from the repository

```powershell
$env:PYTHONPATH = "src"
python -m osint_platform image analyze "C:\path\to\photo.jpg"
```

The default evidence directory is `.osint-data`. Override it with `--data-dir` and associate the image with a safe local case identifier using `--case-id`.

ExifTool is preferred when it is on `PATH`. If it is unavailable, the command uses Pillow's smaller EXIF reader and records that limitation in the JSON result.

## Test

```powershell
python -m pytest
```
