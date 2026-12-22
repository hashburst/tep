"""Verify the sealed candidate's internal bindings; OIDC verification is separate."""
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile

VERSION = "1.0.1-mainnet-observer"
ARTIFACT = f"tep-v{VERSION}.tar.gz"
NAMES = {ARTIFACT, "release-manifest.json", "sbom.spdx.json", "provenance.json"}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def members(raw, inner=False):
    result = {}
    # gzip.decompress rejects non-gzip trailing data; tar parsing alone may ignore it.
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw)), mode="r:") as archive:
        seen = set()
        for item in archive:
            path = PurePosixPath(item.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("unsafe path")
            name = path.as_posix()
            if name in seen:
                raise ValueError("duplicate member")
            seen.add(name)
            if item.isdir() and inner:
                continue
            if not item.isfile():
                raise ValueError("nonregular archive member")
            result[name] = archive.extractfile(item).read()
    return result

def verify(raw, commit):
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("source SHA")
    outer = members(raw)
    if set(outer) != NAMES:
        raise ValueError("archive membership")
    manifest = json.loads(outer["release-manifest.json"])
    expected = {"artifact": ARTIFACT, "artifact_sha256": digest(outer[ARTIFACT]),
                "sbom_sha256": digest(outer["sbom.spdx.json"]),
                "provenance_sha256": digest(outer["provenance.json"]),
                "source_commit": commit, "version": VERSION,
                "scope": "checkpoint-observer", "production_activation": False,
                "live_federation_verified": False}
    if manifest != expected:
        raise ValueError("manifest mismatch")
    provenance = json.loads(outer["provenance.json"])
    if provenance != {"schema": "hb-tep-provenance-v1", "repository": "hashburst/tep",
                      "source_commit": commit, "workflow": "mainnet-observer-candidate.yml",
                      "scope": "checkpoint-observer", "live_federation_verified": False,
                      "production_activation": False}:
        raise ValueError("provenance mismatch")
    files = members(outer[ARTIFACT], inner=True)
    sbom = json.loads(outer["sbom.spdx.json"])
    listed = {}
    for entry in sbom["files"]:
        name = PurePosixPath(entry["fileName"]).as_posix()
        if name in listed: raise ValueError("duplicate SBOM entry")
        listed[name] = entry["checksums"][0]["checksumValue"]
    if listed != {n: digest(data) for n, data in files.items()}:
        raise ValueError("SBOM mismatch")
    if not {"src/hashburst_tep/mainnet_observer.py", "tools/testnet_peer_v040.py",
            "requirements-rc1.txt"}.issubset(files):
        raise ValueError("required runtime content missing")

if __name__ == "__main__":
    try:
        verify(Path(sys.argv[1]).read_bytes(), sys.argv[2])
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, IndexError):
        print("TEP_OBSERVER_CANDIDATE_INTERNAL_BINDING=FAIL", file=sys.stderr)
        sys.exit(1)
    print("TEP_OBSERVER_CANDIDATE_INTERNAL_BINDING=PASS")
    print("TEP_OBSERVER_CANDIDATE_ATTESTATION=NOT_VERIFIED_BY_THIS_TOOL")
