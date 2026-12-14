#!/usr/bin/env python3
"""Generate deterministic CycloneDX SBOM for a NEXUS-Q binary release."""
from __future__ import annotations
import argparse, hashlib, json, subprocess, tomllib
from collections import Counter
from pathlib import Path

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--version",required=True); ap.add_argument("--output",required=True); ap.add_argument("--commit",default="")
    a=ap.parse_args()
    m=json.loads(subprocess.check_output(["cargo","metadata","--format-version","1","--locked"]))
    packages={p["id"]:p for p in m["packages"]}
    lock=tomllib.load(open("Cargo.lock","rb")); checks={}
    for e in lock.get("package",[]):
        if e.get("checksum"):
            k=(e["name"],e["version"],e.get("source")); assert k not in checks; checks[k]=e["checksum"]
    nodes={n["id"]:n for n in m["resolve"]["nodes"]}; members=set(m["workspace_members"])
    def edges(n): return [d["pkg"] for d in n.get("deps",[]) if {k.get("kind") for k in d.get("dep_kinds",[])}-{"dev"}]
    reachable=set(); stack=list(members)
    while stack:
        cur=stack.pop()
        if cur in reachable or cur not in nodes: continue
        reachable.add(cur); stack.extend(edges(nodes[cur]))
    counts=Counter((packages[i]["name"],packages[i]["version"]) for i in reachable)
    def ref(p):
        base=f"pkg:cargo/{p['name']}@{p['version']}"
        if counts[(p["name"],p["version"])]>1:
            origin=p.get("source") or p["manifest_path"]
            return f"{base}?source={hashlib.sha256(origin.encode()).hexdigest()[:12]}"
        return base
    root_ref=f"urn:nexusq:release:{a.version}:root"; components=[]
    for pid in sorted(reachable,key=lambda i:(packages[i]["name"],packages[i]["version"],packages[i].get("source") or "")):
        p=packages[pid]; c={"type":"library","bom-ref":ref(p),"name":p["name"],"version":p["version"],"purl":ref(p)}
        src=p.get("source")
        if src and src.startswith("registry+"):
            checksum=checks.get((p["name"],p["version"],src)); assert checksum and len(checksum)==64
            c["hashes"]=[{"alg":"SHA-256","content":checksum}]
        if p.get("license"): c["licenses"]=[{"expression":p["license"]}]
        if p.get("repository"): c["externalReferences"]=[{"type":"vcs","url":p["repository"]}]
        components.append(c)
    deps=[]
    for pid in sorted(reachable,key=lambda i:(packages[i]["name"],packages[i]["version"],packages[i].get("source") or "")):
        deps.append({"ref":ref(packages[pid]),"dependsOn":sorted({ref(packages[d]) for d in edges(nodes[pid]) if d in reachable})})
    deps.append({"ref":root_ref,"dependsOn":sorted({ref(packages[m]) for m in members if m in reachable})})
    serial_src=f"{a.version}:{a.commit}:{hashlib.sha256(Path('Cargo.lock').read_bytes()).hexdigest()}"
    bom={"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":f"urn:nexusq:release:{a.version}:{hashlib.sha256(serial_src.encode()).hexdigest()[:16]}","version":1,
      "metadata":{"component":{"type":"application","bom-ref":root_ref,"name":"nexusq","version":a.version}},
      "components":components,"dependencies":deps}
    out=Path(a.output); out.parent.mkdir(parents=True,exist_ok=True); out.write_text(json.dumps(bom,indent=2,sort_keys=False)+"\n")
    print(f"SBOM: {len(components)} components, {len(deps)} dependency entries")
if __name__=="__main__": main()
