#!/bin/sh
# oss-repo-checkup P6：沙箱内的包装脚本（PID 命名空间内运行）。用法：wrap.sh <秒> <命令...>
# 目标命令的输出写到 /work（tmpfs），运行结束后把观测日志打印到标准输出供宿主读取。
t="$1"; shift
mkdir -p /work/home
: > /work/_audit.jsonl
timeout -s KILL "$t" "$@" </dev/null >/work/_stdout.txt 2>&1
rc=$?
# 尾部校验行：tmpfs 写满（ENOSPC）时写入失败，宿主据此判「无法判断」。
printf '{"rt":"wrap","k":"_wrap_end"}\n' >> /work/_audit.jsonl 2>/dev/null
w=$?
n=$(wc -c < /work/_audit.jsonl 2>/dev/null || echo 999999999)
printf '\n@@OSS_REPO_CHECKUP_AUDIT_BEGIN\n'
head -c 4000000 /work/_audit.jsonl
# 尾部只由本脚本写，且在审计内容之后：宿主用 rfind 找最后一个结束标记，并要求退出码标记全局唯一。
printf '\n@@OSS_REPO_CHECKUP_AUDIT_END\n@@OSS_REPO_CHECKUP_AUDIT_BYTES %s\n@@OSS_REPO_CHECKUP_WRAP_WRITE %s\n@@OSS_REPO_CHECKUP_RC %s\n' "$n" "$w" "$rc"
