#!/usr/bin/env bash
# Local appsec check. Runs the same stages, pins and gates as the CI pipeline
# (appsec-pipeline), on this machine, with no GitHub Actions involved.
# Source: src/check.sh.in in appsec-pipeline. Rendered by `python3 scripts/render.py`.
# Do not edit scripts/check.sh by hand; copy the rendered file into other repos.
#
#   scripts/check.sh                  run every stage, print a pass/fail summary
#   scripts/check.sh --only secrets   run listed stages (comma separated)
#   scripts/check.sh --skip sast      leave stages out (shown as SKIPPED)
#   scripts/check.sh --with-sbom      also build the CycloneDX SBOM (never blocks)
#   scripts/check.sh --install-hook   install a git pre-push hook that runs this
#   scripts/check.sh --uninstall-hook remove that hook
#
# Stages: tests, secrets, deps, sast, sbom (opt in).
# Per-repo settings go in .appsec-check.env at the repo root (plain bash):
#   CHECK_TESTS="pytest -q"                  # test command; default is guessed
#   OSV_LOCKFILES="requirements.txt"         # one per line; default scans the repo
#   SEMGREP_CONFIGS="p/python p/security-audit"
# Needs: bash, git, curl, sha256sum, python3, and docker (for Semgrep).
# Exit 0 only if every stage that ran passed. Any FAIL exits 1.
set -uo pipefail

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
OSV_SCANNER_VERSION="2.7.1"
OSV_SCANNER_SHA256="fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"
SEMGREP_IMAGE="semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8"
SYFT_VERSION="1.57.2"
SYFT_SHA256="ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b"
export GITLEAKS_VERSION GITLEAKS_SHA256 OSV_SCANNER_VERSION OSV_SCANNER_SHA256 SEMGREP_IMAGE SYFT_VERSION SYFT_SHA256

HOOK_MARK="# appsec-check pre-push hook"

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "Run this inside a git repo."; exit 2; }
cd "$ROOT" || exit 2

install_hook() {
  local hook; hook="$(git rev-parse --git-path hooks/pre-push)"
  if [ -e "$hook" ] && ! grep -q "$HOOK_MARK" "$hook"; then
    echo "A different pre-push hook already exists at $hook. Not overwriting it."; exit 1
  fi
  mkdir -p "$(dirname "$hook")"
  printf '#!/usr/bin/env bash\n%s\n# Blocks the push if the local check fails. Skip once with: git push --no-verify\nexec "$(git rev-parse --show-toplevel)/scripts/check.sh"\n' "$HOOK_MARK" > "$hook"
  chmod +x "$hook"
  echo "Installed $hook. Skip once with: git push --no-verify"
}
uninstall_hook() {
  local hook; hook="$(git rev-parse --git-path hooks/pre-push)"
  if [ -e "$hook" ] && grep -q "$HOOK_MARK" "$hook"; then rm "$hook"; echo "Removed $hook"
  else echo "No appsec-check hook installed."; fi
}

ONLY=""; SKIP=""; SBOM_ON=0
while [ $# -gt 0 ]; do
  case "$1" in
    --only) ONLY="${2:-}"; shift 2 || true;;
    --skip) SKIP="${2:-}"; shift 2 || true;;
    --with-sbom) SBOM_ON=1; shift;;
    --install-hook) install_hook; exit $?;;
    --uninstall-hook) uninstall_hook; exit $?;;
    -h|--help) sed -n '2,22p' "$0"; exit 0;;
    *) echo "Unknown option: $1 (try --help)"; exit 2;;
  esac
done

[ -f .appsec-check.env ] && . ./.appsec-check.env
OSV_LOCKFILES="${OSV_LOCKFILES:-}"
SEMGREP_CONFIGS="${SEMGREP_CONFIGS:-p/default}"
export OSV_LOCKFILES SEMGREP_CONFIGS

# Tool cache, keyed by the pins so a bump gets a fresh directory.
pin_key="$(printf '%s' "$GITLEAKS_SHA256$OSV_SCANNER_SHA256$SYFT_SHA256" | sha256sum | cut -c1-12)"
TOOLS="${APPSEC_CHECK_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/appsec-check}/$pin_key"
LOGS="$(mktemp -d "${TMPDIR:-/tmp}/appsec-check.XXXXXX")"
mkdir -p "$TOOLS/steps"
export RUNNER_TEMP="$TOOLS" GITHUB_WORKSPACE="$ROOT"
trap 'rm -f "$ROOT/.semgrep-out.json"' EXIT

# The step scripts and gates, written out at render time (same files as CI).
write_files() {
cat > "$TOOLS/steps/install_gitleaks.sh" <<'GATE_EOF'
# Install gitleaks into $RUNNER_TEMP: pinned release, sha256 checked before use.
cd "$RUNNER_TEMP"
tarball="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
curl -sSfLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${tarball}"
echo "${GITLEAKS_SHA256}  ${tarball}" | sha256sum -c -
tar xzf "${tarball}" gitleaks
GATE_EOF
cat > "$TOOLS/steps/install_osv_scanner.sh" <<'GATE_EOF'
# Install OSV-Scanner into $RUNNER_TEMP: pinned release, sha256 checked before use.
cd "$RUNNER_TEMP"
bin="osv-scanner_linux_amd64"
curl -sSfLO "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/${bin}"
echo "${OSV_SCANNER_SHA256}  ${bin}" | sha256sum -c -
install -m 0755 "${bin}" ./osv-scanner
GATE_EOF
cat > "$TOOLS/steps/install_syft.sh" <<'GATE_EOF'
# Install Syft into $RUNNER_TEMP: pinned release, sha256 checked before use.
cd "$RUNNER_TEMP"
tarball="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
curl -sSfLO "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${tarball}"
echo "${SYFT_SHA256}  ${tarball}" | sha256sum -c -
tar xzf "${tarball}" syft
GATE_EOF
cat > "$TOOLS/steps/osv_scan.sh" <<'GATE_EOF'
# Run OSV-Scanner. Lockfiles come from $OSV_LOCKFILES, one per line (DECISIONS D7).
args=()
if [ -n "$(printf '%s' "$OSV_LOCKFILES" | tr -d '[:space:]')" ]; then
  while IFS= read -r line; do
    line="$(printf '%s' "$line" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -z "$line" ] && continue
    case "$line" in -*) echo "osv-lockfiles entry may not start with '-': $line"; exit 2;; esac
    args+=(--lockfile "$line")
  done <<< "$OSV_LOCKFILES"
else
  args+=(-r .)
fi
code=0
# JSON goes to stdout; everything else goes to stderr.
"$RUNNER_TEMP/osv-scanner" scan source --format json "${args[@]}" > "$RUNNER_TEMP/osv.json" || code=$?
# 0 = no findings, 1 = findings (the gate decides). Anything else is a scanner
# error, including 128 = no lockfiles found. Fail closed; turn the job off instead.
if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then
  echo "osv-scanner failed with exit code $code"; exit 1
fi
GATE_EOF
cat > "$TOOLS/steps/semgrep_scan.sh" <<'GATE_EOF'
# Run Semgrep from its pinned image. Configs come from $SEMGREP_CONFIGS (DECISIONS D7).
args=()
for cfg in $SEMGREP_CONFIGS; do
  # Registry packs (p/..., r/...) or a rule file in the repo. Nothing that looks like a flag.
  if ! printf '%s' "$cfg" | grep -Eq '^((p|r)/[A-Za-z0-9._-]+|[A-Za-z0-9._][A-Za-z0-9._/-]*[.]ya?ml)$'; then
    echo "semgrep-configs entry not allowed: $cfg"; exit 2
  fi
  args+=(--config "$cfg")
done
[ "${#args[@]}" -gt 0 ] || { echo "semgrep-configs is empty"; exit 2; }
code=0
docker run --rm -e SEMGREP_SEND_METRICS=off -v "$GITHUB_WORKSPACE:/src" -w /src "$SEMGREP_IMAGE" semgrep scan "${args[@]}" --metrics=off --json --output /src/.semgrep-out.json . || code=$?
# 0 = ran (findings or not); the gate decides. Anything else is a scan error.
if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then
  echo "semgrep failed with exit code $code"; exit 1
fi
mv "$GITHUB_WORKSPACE/.semgrep-out.json" "$RUNNER_TEMP/semgrep.json"
GATE_EOF
cat > "$TOOLS/osv_gate.py" <<'GATE_EOF'
"""CI blocking threshold for OSV-Scanner results (appsec-pipeline DECISIONS D3; first set in agent-identity-lab D14).

Usage: python3 osv_gate.py osv.json

Reads OSV-Scanner's JSON output and decides:
- block (exit 1): a high or critical finding that has a fixed release, or a
  finding with no known severity that has a fixed release (fail closed);
- report only (exit 0): medium and low findings, and anything with no fix yet.
  These go on the calling repo's known-issues list.
- exit 2: the report is missing or not in the expected shape (fail closed).

Entries that are aliases of each other (a PYSEC id and its GHSA id) count as one
finding and take the highest severity any of them carries. Stdlib only.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass

RANK = {"UNKNOWN": -1, "LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
BLOCKING = {"HIGH", "CRITICAL", "UNKNOWN"}
RELEASE_RANGES = {"ECOSYSTEM", "SEMVER"}


@dataclass(frozen=True)
class Finding:
    package: str
    version: str
    ids: tuple[str, ...]
    severity: str
    fixed: tuple[str, ...]

    @property
    def blocks(self) -> bool:
        return bool(self.fixed) and self.severity in BLOCKING


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def _label(value) -> str:
    text = str(value or "").strip().upper()
    if text == "MODERATE":
        return "MEDIUM"
    return text if text in RANK else "UNKNOWN"


def _from_score(value) -> str:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def _higher(a: str, b: str) -> str:
    return a if RANK[a] >= RANK[b] else b


def _fixes(vuln: dict, package: str) -> set[str]:
    out = set()
    for affected in vuln.get("affected") or []:
        if _norm((affected.get("package") or {}).get("name", "")) != _norm(package):
            continue
        for rng in affected.get("ranges") or []:
            if rng.get("type") not in RELEASE_RANGES:
                continue
            for event in rng.get("events") or []:
                if "fixed" in event:
                    out.add(str(event["fixed"]))
    return out


def _package_findings(entry: dict) -> list[Finding]:
    pkg = entry.get("package") or {}
    name, version = str(pkg.get("name", "?")), str(pkg.get("version", "?"))
    vulns = entry.get("vulnerabilities") or []

    # Union-find over ids and aliases, so alias entries become one finding.
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        parent[find(a)] = find(b)

    for v in vulns:
        vid = str(v.get("id", "?"))
        find(vid)
        for alias in v.get("aliases") or []:
            union(vid, str(alias))

    severity: dict[str, str] = {}
    fixed: dict[str, set[str]] = {}
    ids: dict[str, set[str]] = {}
    for v in vulns:
        vid = str(v.get("id", "?"))
        root = find(vid)
        ids.setdefault(root, set()).add(vid)
        sev = _label((v.get("database_specific") or {}).get("severity"))
        severity[root] = _higher(severity.get(root, "UNKNOWN"), sev)
        fixed.setdefault(root, set()).update(_fixes(v, name))

    for group in entry.get("groups") or []:
        members = [str(i) for i in group.get("ids") or [] if str(i) in parent]
        if members:
            root = find(members[0])
            severity[root] = _higher(severity.get(root, "UNKNOWN"), _from_score(group.get("max_severity")))

    return [
        Finding(name, version, tuple(sorted(ids[r])), severity.get(r, "UNKNOWN"), tuple(sorted(fixed[r])))
        for r in sorted(ids)
    ]


def findings(report: dict) -> list[Finding]:
    """Every finding in an OSV-Scanner JSON report."""
    out: list[Finding] = []
    for result in report.get("results") or []:
        for entry in result.get("packages") or []:
            out.extend(_package_findings(entry))
    return out


def split(found: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """(blocking, report_only)."""
    return [f for f in found if f.blocks], [f for f in found if not f.blocks]


def _line(f: Finding) -> str:
    fix = ", ".join(f.fixed) if f.fixed else "no fix yet"
    return f"{f.package} {f.version}: {' / '.join(f.ids)} [{f.severity}] fixed in: {fix}"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: osv_gate.py OSV_JSON", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as fh:
            report = json.load(fh)
        if not isinstance(report, dict) or not isinstance(report.get("results", []), list):
            raise ValueError("unexpected report shape")
        found = findings(report)
    except Exception as exc:  # fail closed on anything unexpected
        print(f"FAIL: could not read OSV report: {exc}", file=sys.stderr)
        return 2

    block, report_only = split(found)
    for f in block:
        print("BLOCK  " + _line(f))
    for f in report_only:
        print("REPORT " + _line(f))
    if block:
        print(f"{len(block)} blocking finding(s): high, critical or unknown severity with a fix. Upgrade, then rerun.")
        return 1
    if report_only:
        print(f"{len(report_only)} non-blocking finding(s). Add them to the known issues in SECURITY.md (or wherever this repo lists them).")
    else:
        print("No known vulnerabilities in the scanned lockfile.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
GATE_EOF
cat > "$TOOLS/semgrep_gate.py" <<'GATE_EOF'
"""CI threshold for Semgrep findings (appsec-pipeline DECISIONS D4; first set in agent-identity-lab D20).

Usage: python3 semgrep_gate.py semgrep.json

- block (exit 1): any finding with severity ERROR (newer rules say HIGH or
  CRITICAL), or a severity it doesn't know;
- report only (exit 0): WARNING and INFO findings (newer rules: MEDIUM and LOW). Real ones go on the calling repo's
  known-issues list; false positives get a `# nosemgrep: <rule>` with a reason;
- exit 2: the report is missing or malformed, or the scan itself hit an error
  (for example the rules failed to download). Fail closed. Stdlib only.
"""
from __future__ import annotations

import json
import sys

# Semgrep's older severities are ERROR / WARNING / INFO. Newer rules use
# CRITICAL / HIGH / MEDIUM / LOW, so MEDIUM and LOW map to WARNING and INFO.
REPORT_ONLY = {"WARNING", "INFO", "MEDIUM", "LOW"}


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: semgrep_gate.py SEMGREP_JSON", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as fh:
            report = json.load(fh)
        if not isinstance(report, dict) or not isinstance(report.get("results"), list):
            raise ValueError("unexpected report shape")
        results = report["results"]
        errors = report.get("errors") or []
    except Exception as exc:
        print(f"FAIL: could not read Semgrep report: {exc}", file=sys.stderr)
        return 2

    scan_errors = [e for e in errors if not isinstance(e, dict) or e.get("level") == "error"]
    for e in scan_errors:
        print(f"SCAN ERROR: {e.get('message') if isinstance(e, dict) else e}")
    if scan_errors:
        return 2

    blocking = 0
    for r in results:
        sev = str((r.get("extra") or {}).get("severity", "")).upper()
        where = f"{r.get('path')}:{(r.get('start') or {}).get('line')}"
        rule = str(r.get("check_id", "?")).rsplit(".", 1)[-1]
        if sev in REPORT_ONLY:
            print(f"REPORT {sev} {rule} {where}")
        else:
            blocking += 1
            print(f"BLOCK  {sev or 'UNKNOWN'} {rule} {where}")
    if blocking:
        print(f"{blocking} blocking Semgrep finding(s). Fix them, or mark a false positive with a reasoned nosemgrep.")
        return 1
    print("No blocking Semgrep findings." if not results else f"{len(results)} non-blocking finding(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
GATE_EOF
}
write_files

need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing required command: $1"; return 1; }; }
ensure_tool() {  # name, install script
  [ -x "$TOOLS/$1" ] && return 0
  need curl && need sha256sum && bash "$TOOLS/steps/$2"
}

stage_tests() {
  local cmd="${CHECK_TESTS:-}"
  if [ -z "$cmd" ]; then
    if [ -f package.json ] && grep -q '"test"' package.json; then cmd="npm test"
    elif [ -d tests ] || [ -f pytest.ini ] || [ -f pyproject.toml ]; then cmd="pytest -q"
    else echo "No test command found. Set CHECK_TESTS in .appsec-check.env."; return 1; fi
  fi
  echo "running: $cmd"; bash -c "$cmd"
}
stage_secrets() {
  ensure_tool gitleaks install_gitleaks.sh || return 1
  "$TOOLS/gitleaks" git --redact -v .
}
stage_deps() {
  ensure_tool osv-scanner install_osv_scanner.sh || return 1
  need python3 || return 1
  bash "$TOOLS/steps/osv_scan.sh" || return 1
  python3 "$TOOLS/osv_gate.py" "$TOOLS/osv.json"
}
stage_sast() {
  need python3 || return 1
  need docker || { echo "Semgrep runs in Docker. Start Docker, or run with --skip sast and say so."; return 1; }
  docker info >/dev/null 2>&1 || { echo "Docker is installed but not running. Start it, or run with --skip sast and say so."; return 1; }
  bash "$TOOLS/steps/semgrep_scan.sh" || return 1
  python3 "$TOOLS/semgrep_gate.py" "$TOOLS/semgrep.json"
}
stage_sbom() {
  ensure_tool syft install_syft.sh || return 1
  "$TOOLS/syft" scan dir:. -o "cyclonedx-json=$TOOLS/sbom.cdx.json" && echo "SBOM written to $TOOLS/sbom.cdx.json"
}

STAGES="tests secrets deps sast"
[ "$SBOM_ON" = 1 ] && STAGES="$STAGES sbom"
[ -n "$ONLY" ] && STAGES="${ONLY//,/ }"
in_list() { case ",${2// /,}," in *",$1,"*) return 0;; esac; return 1; }

results=(); fail=0
for s in $STAGES; do
  if ! declare -F "stage_$s" >/dev/null; then echo "Unknown stage: $s"; exit 2; fi
  if [ -n "$SKIP" ] && in_list "$s" "${SKIP//,/ }"; then results+=("SKIPPED  $s  (by request)"); continue; fi
  echo; echo "=== $s ==="
  start=$SECONDS
  if "stage_$s" 2>&1 | tee "$LOGS/$s.log"; [ "${PIPESTATUS[0]}" -eq 0 ]; then
    results+=("PASS     $s  ($((SECONDS-start))s)")
  else
    results+=("FAIL     $s  ($((SECONDS-start))s, log: $LOGS/$s.log)"); fail=1
  fi
done

echo; echo "=== appsec-check summary ==="
echo "commit: $(git rev-parse --short HEAD 2>/dev/null)$(git diff --quiet HEAD 2>/dev/null || echo ' (uncommitted changes)')   date: $(date -u +%Y-%m-%dT%H:%MZ)"
printf '%s\n' "${results[@]}"
if [ "$fail" -eq 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; fi
exit "$fail"
