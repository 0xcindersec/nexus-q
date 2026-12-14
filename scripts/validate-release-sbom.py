#!/usr/bin/env python3
"""Validate a release SBOM against vendored official CycloneDX 1.5 schema."""
from __future__ import annotations
import json, sys
from pathlib import Path
from jsonschema import Draft7Validator, RefResolver

def validate(path: Path) -> list[str]:
    schema_dir = Path(__file__).parent / "schemas"
    schema = json.loads((schema_dir / "bom-1.5.schema.json").read_text(encoding="utf-8"))
    store = {}
    for name in ("bom-1.5.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((schema_dir / name).read_text(encoding="utf-8"))
        store[name] = doc
        if doc.get("$id"):
            store[doc["$id"]] = doc
    resolver = RefResolver(base_uri=schema.get("$id", "bom-1.5.schema.json"), referrer=schema, store=store)
    bom = json.loads(path.read_text(encoding="utf-8"))
    errors=[]
    if bom.get("bomFormat") != "CycloneDX": errors.append("bomFormat: must be CycloneDX")
    if bom.get("specVersion") != "1.5": errors.append("specVersion: must be 1.5")
    validator = Draft7Validator(schema, resolver=resolver)
    return errors + [f"{'.'.join(str(x) for x in e.absolute_path) or '<root>'}: {e.message}" for e in sorted(validator.iter_errors(bom), key=lambda e: list(e.absolute_path))]

def main() -> int:
    if len(sys.argv) != 2:
        print("usage: validate-release-sbom.py <sbom.cdx.json>", file=sys.stderr); return 2
    errors = validate(Path(sys.argv[1]))
    if errors:
        for e in errors: print(f"::error::CycloneDX 1.5 schema: {e}")
        return 1
    print("CycloneDX 1.5 schema validation OK")
    return 0
if __name__ == "__main__": raise SystemExit(main())
