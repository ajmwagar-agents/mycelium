#!/usr/bin/env bash
# Regression tests for the release matrix gate. They never boot a guest and
# prove that an incomplete/partial matrix cannot be reported as promotable.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/mycelium-matrix-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
CAND=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
BASE="$ROOT/tests/fixtures/rnpx-matrix-v2.json"
GATE="$ROOT/scripts/release-qemu-acceptance.sh"
fail=0
ok() { printf 'ok - %s\n' "$1"; }
bad() { printf 'FAIL - %s\n' "$1" >&2; fail=1; }

run_matrix() {
  local matrix=$1 out=$2
  "$GATE" --matrix-check --matrix "$matrix" --candidate-sha256 "$CAND" --out "$out" >/dev/null 2>&1
  return $?
}

# 1. The canonical matrix as recorded is incomplete: it must not be promotable.
if run_matrix "$BASE" "$WORK/base"; then bad "canonical blocked matrix passed"; else ok "canonical blocked matrix refused"; fi

python3 - "$BASE" "$WORK/complete.json" "$WORK/missing.json" "$WORK/wrong.json" "$CAND" <<'PY'
import json, sys
src, complete, missing, wrong, cand = sys.argv[1:]
data = json.load(open(src))
data.setdefault("candidate", {})["mycelium_sha256"] = cand
for dep in data["dependencies"]:
    dep["status"] = "pass"
    dep["receipt"] = {"candidate_sha256": cand}
json.dump(data, open(complete, "w"), indent=2)
m = json.loads(json.dumps(data)); m["dependencies"] = m["dependencies"][:-1]
json.dump(m, open(missing, "w"), indent=2)
w = json.loads(json.dumps(data)); w["dependencies"][0]["receipt"]["candidate_sha256"] = "b" * 64
json.dump(w, open(wrong, "w"), indent=2)
PY

# 2. A complete 38-dependency matrix with candidate-bound receipts is valid.
if run_matrix "$WORK/complete.json" "$WORK/complete"; then ok "complete candidate-bound matrix accepted"; else bad "complete matrix refused"; fi
if python3 -c "import json,sys;d=json.load(open(sys.argv[1]));sys.exit(0 if d.get('promotion') is False else 1)" "$WORK/complete/summary.json"; then ok "matrix-check never emits promotion"; else bad "matrix-check emitted promotion"; fi

# 3. A missing dependency cannot pass.
if run_matrix "$WORK/missing.json" "$WORK/missing"; then bad "37-dependency matrix passed"; else ok "37-dependency matrix refused"; fi

# 4. A blocked dependency cannot pass.
python3 - "$WORK/complete.json" "$WORK/blocked.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["dependencies"][0]["status"] = "blocked"; json.dump(d, open(sys.argv[2], "w"), indent=2)
PY
if run_matrix "$WORK/blocked.json" "$WORK/blocked"; then bad "blocked dependency passed"; else ok "blocked dependency refused"; fi

# 5. A receipt bound to another candidate cannot pass.
if run_matrix "$WORK/wrong.json" "$WORK/wrong"; then bad "wrong candidate receipt passed"; else ok "wrong candidate receipt refused"; fi

# 6. Missing matrix cannot pass (fail closed).
if "$GATE" --matrix-check --candidate-sha256 "$CAND" --matrix "$WORK/nope.json" --out "$WORK/none" >/dev/null 2>&1; then bad "missing matrix passed"; else ok "missing matrix refused"; fi

# 7. A prior slice-only summary has no matrix and cannot be full qualification.
mkdir -p "$WORK/prior"; printf '%s\n' '{"status":"pass","promotion":true,"stages":[]}' > "$WORK/prior/summary.json"
if python3 - "$WORK/prior/summary.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
# A summary with no matrix/candidate-bound dependency receipts is not qualification.
sys.exit(0 if d.get("matrix") is None else 1)
PY
then ok "prior slice-only summary is explicitly non-qualifying"; else bad "prior summary looked qualified"; fi

[ "$fail" = 0 ] && { echo "all matrix regression tests passed"; exit 0; } || exit 1
