#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PY="${ROOT_DIR}/.venv/bin/python"
PYTEST="${ROOT_DIR}/.venv/bin/pytest"
FLAKE8="${ROOT_DIR}/.venv/bin/flake8"

if [ ! -x "$PY" ]; then
  echo "[FAIL] .venv not found. Fix: python3.12 -m venv .venv && uv pip install -r requirements.txt pytest pytest-asyncio pytest-cov flake8"
  exit 1
fi

echo "==> [1/5] Secret hygiene scan (ensuring no real keys in git-tracked files)"
if git ls-files | xargs grep -nE '(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{20,})' 2>/dev/null | grep -vE '(tests/|evals/|README\.md|pii_secret_scanner\.py|security\.py|knowledge_base\.py|check_all\.sh)'; then
  echo "[FAIL] Potential real secret detected in tracked source file. Remove it and use .env instead."
  exit 1
fi
echo "    OK: zero real secrets found in tracked source files."

echo "==> [2/5] Python 3.10/3.11 syntax compatibility check"
"$PY" -c '
import io, pathlib, re, sys, tokenize
root = pathlib.Path(".")
bad = []
for p in sorted(root.rglob("*.py")):
    if ".venv" in p.parts or "node_modules" in p.parts:
        continue
    src = p.read_text(encoding="utf-8")
    for i, line in enumerate(src.splitlines(), 1):
        if re.search(r"\b(datetime\.UTC|tomllib|TaskGroup|ExceptionGroup|typing\.Self)\b", line):
            bad.append(f"{p}:{i}: Python 3.11+ only API")
    fstack, expr_depth = [], 0
    for tt, ts, (sline, _), _, _ in tokenize.generate_tokens(io.StringIO(src).readline):
        if tt == tokenize.FSTRING_START:
            q = ts.lstrip("fFrRuUbB")
            if fstack and q == fstack[-1]:
                bad.append(f"{p}:{sline}: nested same-quote f-string breaks Python <3.12")
            fstack.append(q)
        elif tt == tokenize.FSTRING_END and fstack:
            fstack.pop()
        elif fstack:
            if tt == tokenize.OP and ts == "{":
                expr_depth += 1
            elif tt == tokenize.OP and ts == "}":
                expr_depth = max(0, expr_depth - 1)
            elif (expr_depth > 0 or len(fstack) >= 2) and chr(92) in ts:
                bad.append(f"{p}:{sline}: backslash inside f-string expression breaks Python <3.12")
if bad:
    for msg in bad:
        print("  [FAIL]", msg)
    sys.exit(1)
'
echo "    OK: Python 3.10/3.11/3.12 syntax compatible."

echo "==> [3/5] Flake8 static lint"
"$FLAKE8" src/ tests/ evals/
echo "    OK: flake8 clean."

echo "==> [4/5] Pytest unit, integration, resilience & Preflight suite"
"$PYTEST" -q
echo "    OK: pytest passed."

echo "==> [5/5] AI, Hybrid RAG Recall@K & OWASP LLM01 Prompt-Injection Eval Suite"
PYTHONPATH=src "$PY" evals/run_evals.py
echo "    OK: all AI & security eval gates passed."
