#!/usr/bin/env python3
"""
Manage digital signature content in a CycloneDX 1.6 SBOM file.

Subcommands:
  add-sig       Read a signature file (.sig / base64) and insert its content
                into the SBOM's top-level 'signature.value' field following
                the CycloneDX 1.6 JSON schema (JSF – JSON Signature Format).

  extract-sig   Extract the signature value from an existing SBOM 'signature'
                section and save it to a file (binary or base64).

Usage:
    python add_key_to_sbom.py add-sig --sbom sbom.json --sig signature.sig \
        [--algorithm ES256] [--output sbom_out.json]

    python add_key_to_sbom.py extract-sig --sbom sbom.json --sig extracted.sig \
        [--format binary|base64]

Supported algorithms (CycloneDX / JSF):
    RS256, RS384, RS512, PS256, PS384, PS512,
    ES256, ES384, ES512, Ed25519, Ed448,
    HS256, HS384, HS512
"""

import argparse
import json
import sys
import os
import base64

SUPPORTED_ALGORITHMS = [
    "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512",
    "Ed25519", "Ed448",
    "HS256", "HS384", "HS512",
]

CYCLONEDX_SPEC_VERSION = "1.6"


# ── I/O helpers ──────────────────────────────────────────────────────

def read_signature_file(sig_path: str) -> bytes:
    """
    Read a signature file and return raw bytes.
    Accepts both binary (.sig / .der) and Base64-encoded text files.
    """
    if not os.path.isfile(sig_path):
        print(f"Error: Signature file not found: {sig_path}", file=sys.stderr)
        sys.exit(1)

    with open(sig_path, "rb") as f:
        raw = f.read()

    # Try to detect if the file is Base64-encoded text
    try:
        text = raw.decode("ascii").strip()
        decoded = base64.b64decode(text, validate=True)
        return decoded
    except Exception:
        # Not valid Base64 – treat as raw binary signature
        return raw


def load_sbom(sbom_path: str) -> dict:
    """Load and validate a CycloneDX SBOM JSON file."""
    if not os.path.isfile(sbom_path):
        print(f"Error: SBOM file not found: {sbom_path}", file=sys.stderr)
        sys.exit(1)

    with open(sbom_path, "r", encoding="utf-8") as f:
        try:
            sbom = json.load(f)
        except json.JSONDecodeError as exc:
            print(f"Error: Invalid JSON in SBOM file: {exc}", file=sys.stderr)
            sys.exit(1)

    if sbom.get("bomFormat") != "CycloneDX":
        print(
            "Error: SBOM does not appear to be a CycloneDX document "
            "(missing or incorrect 'bomFormat').",
            file=sys.stderr,
        )
        sys.exit(1)

    spec_version = sbom.get("specVersion", "")
    if not spec_version.startswith("1."):
        print(
            f"Warning: Expected specVersion 1.x, got '{spec_version}'.",
            file=sys.stderr,
        )

    return sbom


def save_sbom(sbom: dict, output_path: str) -> None:
    """Write the updated SBOM to a JSON file."""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"Updated SBOM written to: {output_path}")


# ── Core logic ───────────────────────────────────────────────────────

def build_signature_section(sig_bytes: bytes, algorithm: str) -> dict:
    """
    Build the CycloneDX 1.6 'signature' object (JSF structure).

    Schema reference:
        signature:
          algorithm: <string>
          value:     <string>   # Base64url-encoded signature bytes
    """
    sig_b64url = (
        base64.urlsafe_b64encode(sig_bytes)
        .rstrip(b"=")
        .decode("ascii")
    )

    signature = {
        "algorithm": algorithm,
        "value": sig_b64url,
    }
    return signature


def add_signature_to_sbom(sbom: dict, signature: dict) -> dict:
    """
    Insert / merge the signature section into the SBOM at the top level.
    If a 'signature' section already exists (e.g. with a publicKey),
    the new fields are merged; otherwise a fresh section is created.
    """
    existing = sbom.get("signature", {})
    existing.update(signature)
    sbom["signature"] = existing
    return sbom


def extract_signature_from_sbom(sbom: dict) -> dict:
    """
    Extract the 'signature' section from a CycloneDX SBOM.
    Exits with an error if the section or its 'value' field is absent.
    """
    signature = sbom.get("signature")
    if not signature:
        print("Error: No 'signature' section found in the SBOM.",
              file=sys.stderr)
        sys.exit(1)

    if not signature.get("value"):
        print("Error: No 'value' (signature data) found inside the "
              "'signature' section.", file=sys.stderr)
        sys.exit(1)

    return signature


def signature_value_to_bytes(signature: dict) -> bytes:
    """Decode the Base64url 'value' field back to raw bytes."""
    val = signature["value"]
    padded = val + "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(padded)


def save_signature_file(sig_bytes: bytes, sig_raw: str, sig_path: str,
                        fmt: str) -> None:
    """Write the signature to a file in the requested format."""
    if fmt == "raw":
        with open(sig_path, "w", encoding="utf-8") as f:
            f.write(sig_raw + "\n")
    elif fmt == "binary":
        with open(sig_path, "wb") as f:
            f.write(sig_bytes)
    else:  # base64
        with open(sig_path, "w", encoding="utf-8") as f:
            f.write(base64.b64encode(sig_bytes).decode("ascii") + "\n")
    print(f"Signature extracted to: {sig_path}")


# ── CLI ──────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Manage signature content in a CycloneDX 1.6 SBOM.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # ── add-sig ──────────────────────────────────────────────────────
    add_p = subparsers.add_parser(
        "add-sig",
        help="Insert a signature into the SBOM signature section.",
    )
    add_p.add_argument(
        "--sbom", required=True,
        help="Path to the input CycloneDX 1.6 SBOM JSON file.",
    )
    add_p.add_argument(
        "--sig", required=True,
        help="Path to the signature file (.sig, .der, or Base64 text).",
    )
    add_p.add_argument(
        "--algorithm", default="ES256",
        choices=SUPPORTED_ALGORITHMS,
        help="Signing algorithm (default: ES256).",
    )
    add_p.add_argument(
        "--output", default=None,
        help="Output file path. Defaults to overwriting the input SBOM.",
    )

    # ── extract-sig ──────────────────────────────────────────────────
    ext_p = subparsers.add_parser(
        "extract-sig",
        help="Extract the signature from the SBOM to a file.",
    )
    ext_p.add_argument(
        "--sbom", required=True,
        help="Path to the CycloneDX 1.6 SBOM JSON file.",
    )
    ext_p.add_argument(
        "--sig", required=True,
        help="Output path for the extracted signature file.",
    )
    ext_p.add_argument(
        "--format", default="raw",
        choices=["raw", "binary", "base64"],
        dest="sig_format",
        help="Output format: 'raw' (default, plain text as stored in SBOM), "
             "'binary' (decoded bytes), or 'base64' (standard Base64).",
    )

    return parser.parse_args()


# ── Sub-command handlers ─────────────────────────────────────────────

def cmd_add_sig(args: argparse.Namespace) -> None:
    """Handle the add-sig sub-command."""
    sbom = load_sbom(args.sbom)

    sig_bytes = read_signature_file(args.sig)
    print(f"Read {len(sig_bytes)} bytes from: {args.sig}")

    signature = build_signature_section(sig_bytes, args.algorithm)
    add_signature_to_sbom(sbom, signature)

    output_path = args.output if args.output else args.sbom
    save_sbom(sbom, output_path)


def cmd_extract_sig(args: argparse.Namespace) -> None:
    """Handle the extract-sig sub-command."""
    sbom = load_sbom(args.sbom)

    signature = extract_signature_from_sbom(sbom)
    sig_raw = signature["value"]
    sig_bytes = signature_value_to_bytes(signature)

    save_signature_file(sig_bytes, sig_raw, args.sig, args.sig_format)

    algo = signature.get("algorithm", "unknown")
    print(f"  Algorithm : {algo}")
    print(f"  Size      : {len(sig_bytes)} bytes")
    print(f"  Format    : {args.sig_format}")


def main() -> None:
    args = parse_args()

    if args.command == "add-sig":
        cmd_add_sig(args)
    elif args.command == "extract-sig":
        cmd_extract_sig(args)


if __name__ == "__main__":
    main()
