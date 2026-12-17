#!/bin/sh
# oss-repo-checkup P6：网络工具替身（只在沙箱 PATH 里）。记录调用后直接失败，从不运行真实工具。
tool=$(basename "$0")
args=$(printf '%s ' "$@" | head -c 400 | base64 | tr -d '\n')
printf '{"rt":"shim","k":"exec","tool":"%s","args_b64":"%s"}\n' "$tool" "$args" >> /work/_audit.jsonl 2>/dev/null
exit 127
