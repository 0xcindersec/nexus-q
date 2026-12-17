#!/usr/bin/env python3
"""Orchestrate the NEXUS-Q <-> liboqs file-exchange interoperability checks.

Usage: run_interop.py <nexusq-harness> <liboqs-harness> <workdir> <summary.json>

For every parameter set (ML-KEM-512/768/1024, ML-DSA-44/65/87) both
directions are exercised. Shared secrets must match byte for byte;
cross-verified signatures must verify, and a tampered signature must be
rejected by the other implementation. Any failure exits non-zero.
"""

import json
import subprocess
import sys
from pathlib import Path

KEM_SETS = ["512", "768", "1024"]
SIG_SETS = ["44", "65", "87"]
MESSAGE = b"nexusq-liboqs-interop-v1: your server, your keys, your data"


def run(binary: str, *args: str, expect: int = 0) -> None:
    result = subprocess.run([binary, *args], capture_output=True, text=True)
    if result.returncode != expect:
        raise SystemExit(
            f"FAIL: {binary} {' '.join(args)} -> exit {result.returncode}, "
            f"expected {expect}\n{result.stdout}{result.stderr}"
        )


def check_kem(nexusq: str, liboqs: str, work: Path, param: str) -> list[str]:
    done = []
    for origin, other, label in [
        (nexusq, liboqs, "nexusq-keygen/liboqs-encaps/nexusq-decaps"),
        (liboqs, nexusq, "liboqs-keygen/nexusq-encaps/liboqs-decaps"),
    ]:
        d = work / f"ml-kem-{param}-{label.split('/')[0]}"
        d.mkdir(parents=True, exist_ok=True)
        run(origin, "kem-keygen", param, str(d / "pk"), str(d / "sk"))
        run(other, "kem-encaps", param, str(d / "pk"), str(d / "ct"), str(d / "ss-encaps"))
        run(origin, "kem-decaps", param, str(d / "sk"), str(d / "ct"), str(d / "ss-decaps"))
        ss_encaps = (d / "ss-encaps").read_bytes()
        ss_decaps = (d / "ss-decaps").read_bytes()
        if len(ss_encaps) != 32 or ss_encaps != ss_decaps:
            raise SystemExit(f"FAIL: ML-KEM-{param} {label}: shared secrets differ")
        done.append(label)
        print(f"OK ML-KEM-{param} {label}")
    return done


def check_sig(nexusq: str, liboqs: str, work: Path, param: str) -> list[str]:
    done = []
    for signer, verifier, label in [
        (nexusq, liboqs, "nexusq-sign/liboqs-verify"),
        (liboqs, nexusq, "liboqs-sign/nexusq-verify"),
    ]:
        d = work / f"ml-dsa-{param}-{label.split('/')[0]}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "msg").write_bytes(MESSAGE)
        run(signer, "sig-keygen", param, str(d / "pk"), str(d / "sk"))
        run(signer, "sig-sign", param, str(d / "sk"), str(d / "msg"), str(d / "sig"))
        run(verifier, "sig-verify", param, str(d / "pk"), str(d / "msg"), str(d / "sig"))
        # Negative case: a tampered signature must be rejected cross-side.
        tampered = bytearray((d / "sig").read_bytes())
        tampered[len(tampered) // 2] ^= 0x01
        (d / "sig-tampered").write_bytes(bytes(tampered))
        run(
            verifier,
            "sig-verify",
            param,
            str(d / "pk"),
            str(d / "msg"),
            str(d / "sig-tampered"),
            expect=1,
        )
        done.append(label)
        done.append(label + " (tampered rejected)")
        print(f"OK ML-DSA-{param} {label} + tampered rejected")
    return done


def main() -> None:
    nexusq, liboqs, workdir, summary_path = sys.argv[1:5]
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)
    summary = {
        "schema": "nexusq-liboqs-interop-v1",
        "liboqs_version": "0.16.0",
        "liboqs_commit": "5a1a854b0dc9f2141bdc771c555ee60c37950183",
        "ml_kem": {},
        "ml_dsa": {},
    }
    for param in KEM_SETS:
        summary["ml_kem"][f"ML-KEM-{param}"] = check_kem(nexusq, liboqs, work, param)
    for param in SIG_SETS:
        summary["ml_dsa"][f"ML-DSA-{param}"] = check_sig(nexusq, liboqs, work, param)
    Path(summary_path).write_text(json.dumps(summary, indent=2) + "\n")
    print("liboqs interoperability: all checks passed")


if __name__ == "__main__":
    main()
