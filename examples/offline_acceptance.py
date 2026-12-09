"""Exercise the TACET CLI's offline acceptance decision on a known-good public proof.

Install crovia-tacet-operator and crovia-seal, download a featured .seal.json
from https://croviatrust.com/registry/tacet/ and supply the operator key_hex
from a trusted copy of trust_root.json. Run:

    python examples/offline_acceptance.py proof.seal.json OPERATOR_KEY_HEX

Exit 0 means both regression checks passed. Offline mode leaves Bitcoin
anchors and drand round bytes unchecked. Keep the original CLI warnings.
"""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def check(path, key, expected_ok):
    result = subprocess.run(
        ["tacet-operator", "verify", str(path), "--operator-pubkey", key, "--offline"],
        capture_output=True, text=True,
    )
    if result.returncode != (0 if expected_ok else 1):
        raise SystemExit(f"{path.name}: unexpected exit {result.returncode}: {result.stderr}")
    verdict = json.loads(result.stdout)
    if verdict["ok"] is not expected_ok or verdict["seal_ok"] is not True:
        raise SystemExit(f"{path.name}: unexpected proof or seal verdict")
    print(json.dumps({field: verdict[field] for field in ("ok", "seal_ok", "warnings")}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path)
    parser.add_argument("operator_key_hex")
    args = parser.parse_args()
    if len(bytes.fromhex(args.operator_key_hex)) != 32:
        parser.error("expected a 32-byte Ed25519 public key")
    check(args.proof, args.operator_key_hex, True)
    bundle = json.loads(args.proof.read_bytes())
    key = bundle["proof"]["key"]
    bundle["proof"]["key"] = ("1" if key[0] == "0" else "0") + key[1:]
    with TemporaryDirectory() as tmp:
        altered = Path(tmp) / "altered.seal.json"
        altered.write_text(json.dumps(bundle), encoding="utf-8")
        check(altered, args.operator_key_hex, False)


if __name__ == "__main__":
    main()
