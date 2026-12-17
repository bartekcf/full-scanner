#!/usr/bin/env python3
"""Offline model bridge; prepares sanitized report models in batch NDJSON mode."""
import json
import sys
from pathlib import Path

from reporting.catalog import Catalog
from reporting.model import brief_cve_candidates, build

MAX_INPUT = 64 * 1024 * 1024


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n")
    sys.stdout.flush()


def register_batch(database_dir: str) -> None:
    project_root = str(Path(__file__).resolve().parents[1])
    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    from app.storage import connect, register_report

    db = connect(database_dir)
    try:
        for line in sys.stdin:
            line = line.rstrip("\n")
            if not line:
                continue
            scan_id, pdf_path = line.split("\t", 1)
            register_report(db, database_dir, scan_id, pdf_path)
    finally:
        db.close()


def main() -> None:
    args = sys.argv[1:]
    if args == ["--validate"]:
        catalog = Catalog()
        print(json.dumps({"rules": len(catalog.rules), "schema_version": 1}))
        return
    if len(args) == 2 and args[0] == "--register-batch":
        register_batch(args[1])
        return
    if args not in (["--batch"], ["--batch", "--brief-white"]):
        raise ValueError("Invalid preparation option")

    brief_white = "--brief-white" in args
    catalog = Catalog()
    seen: set[str] = set()

    for raw_line in sys.stdin:
        path_str = raw_line.rstrip("\r\n")
        if not path_str:
            continue
        path = Path(path_str)
        try:
            if path.stat().st_size > MAX_INPUT:
                emit({"path": path_str, "error": "Plik przekracza 64 MiB."})
                continue
            scan = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(scan, dict) or scan.get("status") not in ("completed", "failed") or not scan.get("scan_id"):
                emit({"path": path_str, "skip": True})
                continue
            scan_id = scan["scan_id"]
            if scan_id in seen:
                emit({"path": path_str, "skip": True})
                continue
            model = build(scan, catalog)
            if brief_white:
                model["brief_cves"] = brief_cve_candidates(scan)
            seen.add(scan_id)
            emit({"path": path_str, "scan_id": scan_id, "model": model})
        except json.JSONDecodeError:
            emit({"path": path_str, "error": "Nieprawidłowy JSON."})
        except Exception as exc:
            # Never echo source values, paths, evidence or stack traces to batch logs.
            emit({"path": path_str, "error": f"Błąd przygotowania modelu ({type(exc).__name__})."})


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Model preparation failed: " + type(exc).__name__, file=sys.stderr)
        sys.exit(1)
