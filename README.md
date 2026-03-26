# sig2sbom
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
