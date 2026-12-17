#!/usr/bin/env bash
# 本地 CI（与 .github/workflows/ci.yml 同一套检查；没有远程仓库也能跑）。
# 用法：scripts/ci.sh        需要：.venv（pip install -r requirements-dev.txt）、gitleaks、可选 detect-secrets
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PY:-.venv/bin/python}"
RUFF="${RUFF:-.venv/bin/ruff}"
step() { printf '\n== %s ==\n' "$1"; }

step "ruff (lint)";                 "$RUFF" check .
step "pytest + 覆盖率(>=93%)";      "$PY" -m pytest --cov --cov-report=term-missing:skip-covered
step "文档命令（README/README.en/FAQ 里的 oss-repo-checkup 命令，离线执行）"; "$PY" -m pytest -q -p no:cacheprovider tests/test_doc_commands.py
step "阈值冻结检查（评估门）";        "$PY" -m oss_repo_checkup.eval check
step "密钥扫描：gitleaks（工作区+历史）"
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --no-banner --redact -v --source . --no-git
  if git rev-parse --git-dir >/dev/null 2>&1; then gitleaks detect --no-banner --redact --source .; fi
else
  echo "未找到 gitleaks" >&2; exit 1
fi
if command -v detect-secrets >/dev/null 2>&1; then
  step "密钥扫描：detect-secrets"
  git ls-files -z | xargs -0 detect-secrets scan | "$PY" -c 'import json,sys; r=json.load(sys.stdin)["results"]; [print("detect-secrets:",k,[x["type"] for x in v]) for k,v in r.items()]; sys.exit(1 if r else 0)'
fi
if [ -n "${GITHUB_TOKEN:-}" ]; then
  step "字面令牌检查（令牌不得出现在工作区或历史里）"
  # 令牌只经 bash 内建 printf 写入 0600 临时文件，再用 -f 读取：不出现在任何子进程的命令行参数（/proc/*/cmdline）里
  TOKEN_PAT="$(umask 077; mktemp)"
  trap 'rm -f "$TOKEN_PAT"' EXIT
  chmod 600 "$TOKEN_PAT"
  printf '%s\n' "$GITHUB_TOKEN" > "$TOKEN_PAT"
  if git grep -qF -f "$TOKEN_PAT" $(git rev-list --all) -- 2>/dev/null || grep -rqF --exclude-dir=.git --exclude-dir=.venv --exclude-dir=cache -f "$TOKEN_PAT" .; then
    rm -f "$TOKEN_PAT"; echo "发现令牌字面量！" >&2; exit 1
  fi
  rm -f "$TOKEN_PAT"
fi
step "完成：全部通过"
