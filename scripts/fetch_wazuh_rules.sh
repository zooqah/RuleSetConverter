#!/usr/bin/env bash
# fetch_wazuh_rules.sh
#
# Download the Wazuh upstream ruleset (`ruleset/rules/*.xml`) from the
# official wazuh/wazuh repository into a gitignored directory used
# only by integration tests.
#
# Wazuh ruleset is licensed under GPLv2 — it is NOT bundled in this
# repository. Running this script pulls the rules into
# ``tests/fixtures/_upstream/`` which is gitignored.
#
# Usage:
#   scripts/fetch_wazuh_rules.sh              # default branch v4.9.0
#   WAZUH_BRANCH=v4.10.0 scripts/fetch_wazuh_rules.sh
#
# After download, integration tests can be run with:
#   pytest -m integration

set -euo pipefail

BRANCH="${WAZUH_BRANCH:-v4.9.0}"
DEST_DIR="${DEST_DIR:-tests/fixtures/_upstream/wazuh}"

# ---------------------------------------------------------------------
# Verify the branch exists before downloading.
# ---------------------------------------------------------------------
echo "verifying branch '${BRANCH}' exists on wazuh/wazuh..."
http_code=$(curl -sfL -o /dev/null -w "%{http_code}" \
    "https://api.github.com/repos/wazuh/wazuh/branches/${BRANCH}" || true)

if [[ "${http_code}" != "200" ]]; then
    # Fall back to tags
    http_code=$(curl -sfL -o /dev/null -w "%{http_code}" \
        "https://api.github.com/repos/wazuh/wazuh/git/ref/tags/${BRANCH}" || true)
fi

if [[ "${http_code}" != "200" ]]; then
    echo "ERROR: branch/tag '${BRANCH}' not found on wazuh/wazuh" >&2
    echo "       set WAZUH_BRANCH=<existing-ref> and retry." >&2
    exit 2
fi

echo "OK. fetching rules into ${DEST_DIR}..."
mkdir -p "${DEST_DIR}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Sparse-checkout just ruleset/rules to save bandwidth/disk.
git -C "$TMP" init -q
git -C "$TMP" remote add origin https://github.com/wazuh/wazuh.git
git -C "$TMP" config core.sparseCheckout true
echo "ruleset/rules/" > "$TMP/.git/info/sparse-checkout"
git -C "$TMP" fetch --depth=1 origin "${BRANCH}" -q
git -C "$TMP" checkout FETCH_HEAD -q

# Copy to destination
cp -R "$TMP/ruleset/rules/." "${DEST_DIR}/"

count=$(find "${DEST_DIR}" -name '*.xml' | wc -l)
echo "fetched ${count} XML files into ${DEST_DIR}"
echo
echo "NOTE: Wazuh ruleset is licensed under GPLv2. These files are NOT"
echo "redistributed with rule-translator; they live under a gitignored path."
