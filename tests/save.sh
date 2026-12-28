#!/usr/bin/env bash
# Offline checks of save-to: save.sh against a mock of GitHub's OIDC endpoint, Opteryx's token
# exchange and the Upload API (tests/mock_opteryx.py). Every path must exit 0, and every failure
# must say so in an annotation, in the summary and as saved=false.
#
# Adapted from Optyk CVE Gate's test/save.sh (mabel-dev/optyk-cve-gate). Set PYTHON to an interpreter with
# tyran installed if `python3` has none.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/.."
python="${PYTHON:-python3}"
tmp="$(mktemp -d)"; trap 'kill "${mock:-}" 2>/dev/null || true; rm -rf "$tmp"' EXIT
port=$((20000 + RANDOM % 20000))

# The rows to save: a real scan of a fixture with two findings, written by run.py --records.
# Credentials are assembled here so this file holds none.
mkdir -p "$tmp/repo/config"
printf 'AWS_ACCESS_KEY_ID=AKIA%s\n' "ABCDEFGHIJKLMNOP" > "$tmp/repo/.env"
printf 'url = "postgres://app:%s@db.internal/app"\n' "Xq7klmnopqrstuvw" > "$tmp/repo/config/db.py"
env -i PATH="$PATH" HOME="$HOME" "$python" "$root/run.py" --path "$tmp/repo" --no-color \
  --records "$tmp/record.ndjson" > "$tmp/scan.log" 2>&1 || true
[ -s "$tmp/record.ndjson" ] || { echo "run.py wrote no records"; cat "$tmp/scan.log"; exit 1; }
rows="$(wc -l < "$tmp/record.ndjson" | tr -d ' ')"

# Run save.sh against the mock refusing $1, with the rows in $2 (default: the fixture's).
run() {
  : > "$tmp/log"; : > "$tmp/summary"; : > "$tmp/outputs"
  python3 "$here/mock_opteryx.py" "$port" "$1" "$tmp/log" & mock=$!
  for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done
  env -i PATH="$PATH" HOME="$HOME" \
    FIDES_SAVE_TO="${SAVE_TO:-acme.security.fides}" FIDES_SAVE_AS="${SAVE_AS:-}" FIDES_RECORD="${2-$tmp/record.ndjson}" \
    FIDES_SCAN_OUTCOME="${OUTCOME:-success}" \
    FIDES_UPLOAD_URL="http://127.0.0.1:$port" FIDES_TOKEN_URL="http://127.0.0.1:$port/token" \
    ACTIONS_ID_TOKEN_REQUEST_URL="${OIDC_URL-http://127.0.0.1:$port/oidc?api-version=2.0}" \
    ACTIONS_ID_TOKEN_REQUEST_TOKEN=request-token \
    GITHUB_STEP_SUMMARY="$tmp/summary" GITHUB_OUTPUT="$tmp/outputs" \
    GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=1 GITHUB_SHA=abc \
    bash "$root/save.sh" > "$tmp/stdout" 2>&1 || { echo "save.sh exited non-zero ($1)"; cat "$tmp/stdout"; exit 1; }
  kill "$mock"; wait "$mock" 2>/dev/null || true
}
calls() { jq -r .call "$tmp/log" | paste -sd, -; }
expect_saved() { grep -qx "saved=$1" "$tmp/outputs" || { echo "$2: outputs: $(cat "$tmp/outputs")"; cat "$tmp/stdout"; exit 1; }; }
expect_said() {
  grep -q "::warning title=Optyk Fides: scan not saved::Not saved to acme.security.fides: .*$1" "$tmp/stdout" \
    || { echo "$2: no warning matching '$1'"; cat "$tmp/stdout"; exit 1; }
  grep -q "Not saved to \`acme.security.fides\`:.*$1" "$tmp/summary" || { echo "$2: summary"; cat "$tmp/summary"; exit 1; }
}

# The rows' columns are exactly the declared ones, in every row, and no row holds a secret.
jq -e -s --slurpfile cols "$root/record-schema.json" 'all(.[]; keys == ($cols[0] | map(.name) | sort))' "$tmp/record.ndjson" > /dev/null \
  || { echo "record columns differ from record-schema.json"; exit 1; }
! grep -q "Xq7klmnopqrstuvw" "$tmp/record.ndjson" || { echo "a row holds the password"; exit 1; }

# The whole flow: OIDC token, exchange, a declared contract appending to the named dataset,
# the rows as one NDJSON file, an idempotent commit.
run none
[ "$(calls)" = "oidc,token,negotiate,data,commit" ] || { echo "happy path calls: $(calls)"; exit 1; }
expect_saved true "happy path"
jq -e 'select(.call == "oidc") | .audience == "https://authenticate.opteryx.app"' "$tmp/log" > /dev/null
jq -e 'select(.call == "token") | .grant_type == "urn:ietf:params:oauth:grant-type:token-exchange" and .subject_token == "github-jwt"' "$tmp/log" > /dev/null
jq -e --slurpfile cols "$root/record-schema.json" --argjson rows "$rows" 'select(.call == "negotiate")
  | .contract == {target: {workspace: "acme", collection: "security", dataset: "fides"},
                  schema: {mode: "declared", columns: $cols[0]}, on_conflict: "append"}
    and .sample_name == "record.ndjson" and .sample_lines == $rows' "$tmp/log" > /dev/null \
  || { echo "negotiate request:"; grep negotiate "$tmp/log"; exit 1; }
jq -e --argjson rows "$rows" 'select(.call == "data") | .lines == $rows and .file_name == "record.ndjson"' "$tmp/log" > /dev/null
jq -e 'select(.call == "commit") | (.idempotency_key | startswith("fides-")) and (.body.message | contains("actions/runs/42"))' "$tmp/log" > /dev/null
grep -q "saved $rows row(s) to acme.security.fides (snapshot snap-1)" "$tmp/summary"
grep -q "::add-mask::opteryx-jwt" "$tmp/stdout"
# No save-as: the exchange names no client. With it: the client is sent, and nothing else changes.
jq -e 'select(.call == "token") | .client_id == null' "$tmp/log" > /dev/null
SAVE_AS=acme_ci run none; expect_saved true "save-as"
jq -e 'select(.call == "token") | .client_id == "acme_ci"' "$tmp/log" > /dev/null \
  || { echo "save-as not sent:"; grep token "$tmp/log"; exit 1; }

# Each failure: exit 0, saved=false, the reason in the annotation and summary, the verdict restated.
OUTCOME=failure run token;     expect_saved false token;     expect_said "Opteryx refused this workflow's OIDC token (authentication failed)" token
grep -q "The scan's verdict stands: it failed" "$tmp/summary"
run oidc;      expect_saved false oidc;      expect_said "GitHub would not issue an OIDC token" oidc
run negotiate; expect_saved false negotiate; expect_said "refused the contract: you may not create acme.security.fides" negotiate
run blocking;  expect_saved false blocking;  expect_said "would not take these columns: extra: 'extra' is not declared" blocking
[ "$(calls)" = "oidc,token,negotiate,abandon" ] || { echo "blocking calls: $(calls)"; exit 1; }
run data;      expect_saved false data;      expect_said "refused the rows: scanned_at row 0 is not a TIMESTAMP" data
[ "$(calls)" = "oidc,token,negotiate,data,abandon" ] || { echo "data calls: $(calls)"; exit 1; }
run commit;    expect_saved false commit;    expect_said "would not commit the rows: catalog unavailable" commit
run short;     expect_saved false short;     expect_said "the commit reports $((rows - 1)) rows written, not $rows" short
grep -q "The scan's verdict stands: it passed" "$tmp/summary"

# Nothing to save, no OIDC permission, a malformed destination: refused before any request.
run none "";                            expect_saved false no-record;  expect_said "the scan did not finish" no-record
run none "$tmp/missing.ndjson";         expect_saved false missing;    expect_said "the scan did not finish" missing
OIDC_URL="" run none;                   expect_saved false no-oidc;    expect_said "permissions: id-token: write" no-oidc
SAVE_TO=acme.fides run none || true
grep -qx "saved=false" "$tmp/outputs" && grep -q "save-to must be WORKSPACE.COLLECTION.DATASET" "$tmp/stdout"
[ ! -s "$tmp/log" ] || { echo "malformed save-to still made requests: $(calls)"; exit 1; }

echo "fides save-to: ok ($rows rows)"
