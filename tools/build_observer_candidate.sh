#!/usr/bin/env bash
# Build the checkpoint-observer candidate; never deploy, tag or publish.
set -euo pipefail
umask 022
[[ $# == 2 && "$1" =~ ^[0-9a-f]{40}$ ]] || { echo "usage: $0 SOURCE_SHA NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
SHA=$1
OUT=$2
[[ "$(git rev-parse HEAD)" == "$SHA" ]] || { echo "Source SHA mismatch" >&2; exit 2; }
[[ ! -e "$OUT" && ! -L "$OUT" ]] || { echo "Output already exists" >&2; exit 2; }
VERSION=1.0.1-mainnet-observer
ARTIFACT="tep-v${VERSION}.tar.gz"
BUNDLE="tep-v${VERSION}-bundle.tar.gz"
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
mkdir "$WORK/root" "$WORK/package"
# Only regular files from the exact commit are eligible.
git ls-tree -r "$SHA" -- src tools deploy requirements-rc1.txt |
  awk '$1 != "100644" && $1 != "100755" {bad=1} END{exit bad}'
git archive "$SHA" src tools deploy requirements-rc1.txt | tar -xf - -C "$WORK/root"
test -f "$WORK/root/src/hashburst_tep/mainnet_observer.py"
test -f "$WORK/root/tools/testnet_peer_v040.py"
test -f "$WORK/root/requirements-rc1.txt"
pack() {
  local root=$1 output=$2
  shift 2
  LC_ALL=C tar --sort=name --format=gnu --mtime='@0' --owner=0 --group=0 --numeric-owner \
    -C "$root" -cf - "$@" | gzip -n > "$output"
}
pack "$WORK/root" "$WORK/package/$ARTIFACT" .
pack "$WORK/root" "$WORK/second.tar.gz" .
cmp "$WORK/package/$ARTIFACT" "$WORK/second.tar.gz"
python3 - "$WORK" "$SHA" "$VERSION" "$ARTIFACT" "$(git show -s --format=%ct "$SHA")" <<'PY'
import datetime, hashlib, json, pathlib, sys
work, commit, version, artifact, source_epoch = sys.argv[1:]
work = pathlib.Path(work)
root, pkg = work / 'root', work / 'package'
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def write(name, obj):
    (pkg / name).write_text(json.dumps(obj, sort_keys=True, separators=(',', ':')) + '\n')
files = [{"fileName": './' + f.relative_to(root).as_posix(),
          "SPDXID": "SPDXRef-File-" + str(i),
          "checksums": [{"algorithm": "SHA256","checksumValue": digest(f)}],
          "licenseConcluded": "NOASSERTION","copyrightText": "NOASSERTION"}
         for i, f in enumerate(sorted(p for p in root.rglob('*') if p.is_file()), 1)]
write('sbom.spdx.json', {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT", "name": 'HashBurst-TEP-' + version,
    "documentNamespace": 'https://github.com/hashburst/tep/sbom/' + commit + '/' + version,
    "creationInfo": {"creators": ["Tool: HashBurst-TEP-observer-candidate-builder"],
                     "created": datetime.datetime.fromtimestamp(int(source_epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
    "files": files})
write('provenance.json', {"schema": "hb-tep-provenance-v1", "repository": "hashburst/tep",
    "source_commit": commit, "workflow": "mainnet-observer-candidate.yml",
    "scope": "checkpoint-observer", "live_federation_verified": False,
    "production_activation": False})
write('release-manifest.json', {"artifact": artifact, "artifact_sha256": digest(pkg / artifact),
    "sbom_sha256": digest(pkg / 'sbom.spdx.json'), "provenance_sha256": digest(pkg / 'provenance.json'),
    "source_commit": commit, "version": version, "scope": "checkpoint-observer",
    "production_activation": False, "live_federation_verified": False})
PY
pack "$WORK/package" "$WORK/$BUNDLE" "$ARTIFACT" sbom.spdx.json provenance.json release-manifest.json
mkdir -- "$OUT"
install -m 0644 "$WORK/$BUNDLE" "$OUT/$BUNDLE"
(cd "$OUT" && sha256sum "$BUNDLE" > SHA256SUMS)
echo TEP_OBSERVER_REPRODUCIBLE_CANDIDATE=PASS
echo TEP_LIVE_FEDERATION=NOT_TESTED
echo TEP_PUBLICATION=NOT_EXECUTED
