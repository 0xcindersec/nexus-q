#!/usr/bin/env python3
"""Negative tests for CycloneDX 1.5 SBOM validation."""
import importlib.util, json, tempfile
from pathlib import Path
spec=importlib.util.spec_from_file_location("validator", Path(__file__).with_name("validate-release-sbom.py"))
validator=importlib.util.module_from_spec(spec); spec.loader.exec_module(validator)
valid={"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79","version":1,"metadata":{"component":{"type":"application","bom-ref":"root","name":"nexusq","version":"4.3.0"}},"components":[],"dependencies":[{"ref":"root","dependsOn":[]}]}
def check(doc):
    with tempfile.NamedTemporaryFile("w",suffix=".json",delete=False) as f:
        json.dump(doc,f); path=Path(f.name)
    try: return validator.validate(path)
    finally: path.unlink()
assert check(valid)==[], check(valid)
for name,mut in [
 ("old serial",lambda d:d.update(serialNumber="urn:nexusq:release:4.3.0:abc")),
 ("wrong spec",lambda d:d.update(specVersion="9.9")),
 ("bad component type",lambda d:d.update(components=[{"type":"bogus","name":"x"}])),
]:
    doc=json.loads(json.dumps(valid)); mut(doc); errors=check(doc)
    assert errors, name; print(f"negative OK: {name}: {errors[0]}")
print("CycloneDX SBOM validation tests OK")
