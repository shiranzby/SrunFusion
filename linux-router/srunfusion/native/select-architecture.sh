#!/bin/sh
# Local release selector. Downloads and remote script execution are not used.
set -eu
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
case $(uname -m) in
  mipsel|mipsle) target=linux-mipsle-softfloat ;;
  mips) # uname alone does not reliably identify endianness on OpenWrt.
    archs=$(opkg print-architecture 2>/dev/null || apk --print-arch 2>/dev/null || true)
    case "$archs" in *mipsel*|*mipsle*) target=linux-mipsle-softfloat;; *mips_*) target=linux-mips-softfloat;; *) printf '%s\n' '无法确认MIPS大小端，请按设备架构手动选择程序。';exit 1;; esac ;;
  aarch64|arm64) target=linux-arm64 ;;
  armv7l) target=linux-arm-7 ;;
  armv6l) target=linux-arm-6 ;;
  armv5*) target=linux-arm-5 ;;
  x86_64) target=linux-amd64 ;;
  i?86) target=linux-386 ;;
  mips64el|mips64le) target=linux-mips64le-softfloat ;;
  mips64) printf '%s\n' '请确认MIPS64 ABI和大小端后手动选择程序。';exit 1 ;;
  ppc64le) target=linux-ppc64le ;;
  riscv64) target=linux-riscv64 ;;
  loongarch64) target=linux-loong64 ;;
  s390x) target=linux-s390x ;;
  *) printf '%s\n' '未知架构，请查看构建清单。';exit 1 ;;
esac
printf '检测到架构：%s\n' "$target"
program="$base/$target/SrunFusion"
[ -f "$program" ] || { printf '缺少对应文件：%s\n' "$program";exit 1; }
[ -x "$program" ] || chmod 700 "$program"
exec "$program" "$@"
