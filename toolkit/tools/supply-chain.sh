#!/usr/bin/env bash
# TK-SUP-002. Run from the checkout root on Linux x86_64. Reports stay outside the scanned tree.
set -euo pipefail
umask 077
out=${1:?usage: bash toolkit/tools/supply-chain.sh NEW_OUTPUT_DIRECTORY [--images]}
[[ $# == 1 || ( $# == 2 && $2 == --images ) ]] || exit 2
mkdir "$out"
out=$(realpath "$out")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
fetch_tool() {
    local tool=$1 url digest bin_digest
    read -r url digest bin_digest < <(python3 -I -c '
import json, sys
pin = json.load(open("toolkit/support-matrix.json"))["tools"][sys.argv[1]]
print(pin["source"], pin["archive_sha256"], pin["binary_sha256"])
' "$tool")
    # Policy limit of five minutes per scanner archive download.
    curl --fail --silent --show-error --location --proto '=https' --max-time 300 "$url" -o "$work/$tool.tgz"
    printf '%s  %s\n' "$digest" "$work/$tool.tgz" | sha256sum --check -
    tar -xOzf "$work/$tool.tgz" "$tool" > "$work/$tool"
    printf '%s  %s\n' "$bin_digest" "$work/$tool" | sha256sum --check -
    chmod 700 "$work/$tool"
    printf '%s  %s\n' "$digest" "$url" >> "$out/tools.sha256"
}
fetch_tool trivy
fetch_tool syft
fetch_tool gitleaks
mkdir "$work/source"
git ls-files -z > "$work/tracked"
# Include new project sources in local pre-commit checks, never ignored environments or scratch outputs.
git ls-files --others --exclude-standard -z -- toolkit rust docs .github SECURITY.md >> "$work/tracked"
tar -cf - --null -T "$work/tracked" | tar -xf - -C "$work/source"
git rev-parse HEAD > "$out/base-commit"
(cd "$work/source" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$out/source.sha256"
# Syft recognizes requirements.txt. Keep all locked dependencies (including bedrock.lock) in the inventory.
sed -nE 's/^([a-zA-Z0-9_.-]+==[0-9.]+).*/\1/p' toolkit/requirements.lock toolkit/bedrock.lock | sort -u > "$work/source/requirements.txt"
root=$PWD
.venv/bin/python -I toolkit/tools/supply_chain_evidence.py inventory "$out" > "$work/images"
export SYFT_CHECK_FOR_APP_UPDATE=false
export TRIVY_CACHE_DIR="$work/maz-cache"
cd "$work"
blocked=0
./gitleaks dir source --redact=100 --no-banner --exit-code 10 --report-format json --report-path "$out/secrets.json" || {
    code=$?
    [[ $code == 10 ]] || exit "$code"
}
"$root/.venv/bin/python" -I "$root/toolkit/tools/supply_chain_evidence.py" secrets "$out" source || blocked=1
./syft scan dir:source -q -o "cyclonedx-json=$out/source.cdx.json"
./trivy sbom --quiet --disable-telemetry --format json --output "$out/source-advisories.json" "$out/source.cdx.json" || blocked=1
cp "$TRIVY_CACHE_DIR/db/metadata.json" "$out/trivy-db.json"
if [[ ${2:-} == --images ]]; then
    # The direct audit produces a Syft SBOM from each verified runtime even if findings block release.
    # Use one local Docker engine for every rebuild and archive.
    [[ -z ${DOCKER_CONTEXT:-} && ${DOCKER_HOST:-unix:///var/run/docker.sock} == unix:///var/run/docker.sock ]] || exit 2
    export DOCKER_HOST=unix:///var/run/docker.sock
    # CI hands over the maz-secrets its build job made (#211), which supply_chain.py takes only at that digest.
    prebuilt=()
    if [[ -n ${MAZ_PREBUILT_MAZ_SECRETS:-} ]]; then
        prebuilt=(--prebuilt "$MAZ_PREBUILT_MAZ_SECRETS" --prebuilt-sha256 "${MAZ_PREBUILT_SHA256:-}")
    fi
    MAZ_VERIFIED_SYFT="$work/syft" "$root/.venv/bin/python" -I "$root/toolkit/tools/supply_chain.py" \
        --out "$out/audit" --cache "$work/maz-cache" "${prebuilt[@]}" || blocked=1
    while read -r name; do
        [[ -s "$out/$name.cdx.json" ]] || { blocked=1; continue; }
        ./trivy sbom --quiet --disable-telemetry --format json --output "$out/$name-advisories.json" "$out/$name.cdx.json" || blocked=1
    done < images
fi
"$root/.venv/bin/python" -I "$root/toolkit/tools/supply_chain_evidence.py" check "$out" "${2:-}" || blocked=1
(
    cd "$out"
    sha256sum base-commit source.sha256 tools.sha256 *.json
    if [[ ${2:-} == --images ]]; then
        sha256sum audit/bom.cdx.json audit/audit.json audit/provenance.json
    fi
) > "$out/evidence.sha256"
exit "$blocked"
