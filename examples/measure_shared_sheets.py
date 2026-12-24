"""Measure shared epoch sheets across two or more local wrapped TACET proofs.

Run with Python 3.10+ and the reference verifier installed:
  python examples/measure_shared_sheets.py --operator-key HEX proof1.json proof2.json

Print compressed sizes and verify every reconstructed bundle offline. Sizes use
identical compact JSON serialization for all comparisons. The shared layout is
an experiment on transport cost, not a public proof format.
"""
import argparse
import gzip
import json
import lzma
from pathlib import Path
from tempfile import TemporaryDirectory

from tacet_operator.prove import verify_file


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def sizes(data):
    return {"gzip": len(gzip.compress(data, compresslevel=6, mtime=0)),
            "xz": len(lzma.compress(data, preset=3))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operator-key", required=True)
    parser.add_argument("proofs", nargs="+", type=Path)
    args = parser.parse_args()
    if len(args.proofs) < 2:
        parser.error("supply at least two proof files")
    if len(bytes.fromhex(args.operator_key)) != 32:
        parser.error("expected a 32-byte operator key")

    bundles = [json.loads(path.read_bytes()) for path in args.proofs]
    originals = [encode(bundle) for bundle in bundles]
    together = sizes(encode(bundles))
    separate = [sizes(original) for original in originals]
    sheets = []
    indices = {}
    references = 0
    for bundle in bundles:
        refs = []
        for sheet in bundle["proof"]["sheets"]:
            key = encode(sheet)
            if key not in indices:
                indices[key] = len(sheets)
                sheets.append(sheet)
            refs.append(indices[key])
        references += len(refs)
        bundle["proof"]["sheets"] = refs

    packed = encode([sheets, bundles])
    sheets, bundles = json.loads(packed)
    verified = []
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "restored.json"
        for bundle, original in zip(bundles, originals):
            bundle["proof"]["sheets"] = [sheets[i] for i in bundle["proof"]["sheets"]]
            restored = encode(bundle)
            if restored != original:
                raise ValueError("JSON round trip changed the proof")
            path.write_bytes(restored)
            verdict = verify_file(path, offline=True, expected_operator_pubkey_hex=args.operator_key)
            if not verdict["ok"]:
                raise ValueError(verdict["errors"])
            verified.append({"query": bundle["query"], "strength": verdict["strength_verified"]})
    print(json.dumps({"separately": {k: sum(row[k] for row in separate) for k in together},
                      "together": together, "shared": sizes(packed), "references": references,
                      "unique_sheets": len(sheets), "verified_offline": verified}, indent=2))


if __name__ == "__main__":
    main()
