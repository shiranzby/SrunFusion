#!/bin/sh
# Explicit installation/cutover. Recovery files are private and never printed.
set -eu
umask 077
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
task_action=${1:-install}
task_service=/etc/init.d/srunfusion
task_old_service=/etc/init.d/srun-pppoe
task_marker=/root/srunfusion/activation-backup

restore_service() {
    task_restore_service=$1
    task_restore_prefix=$2
    [ -x "$task_restore_service" ] || return 0
    if [ "$(cat "$task_backup/$task_restore_prefix-enabled")" = 1 ]; then
        "$task_restore_service" enable || task_recovery_failed=1
    else
        "$task_restore_service" disable || task_recovery_failed=1
    fi
    if [ "$(cat "$task_backup/$task_restore_prefix-running")" = 1 ]; then
        "$task_restore_service" start || task_recovery_failed=1
    fi
}

recover() {
    [ ! -f "$task_backup/committed" ] || return 0
    mkdir "$task_backup/recovering" 2>/dev/null || return 0
    task_recovery_failed=0
    "$task_service" stop || task_recovery_failed=1
    restore_service "$task_service" new
    restore_service "$task_old_service" old
    [ "$task_recovery_failed" = 0 ] || { rmdir "$task_backup/recovering"; return 1; }
    : > "$task_backup/recovered"
}

if [ "$task_action" = _recover ]; then
    task_backup=$2
    sleep "$3"
    recover
    exit 0
fi

[ "$(id -u)" = 0 ] || { echo '需要root权限，未修改服务。' >&2; exit 1; }
task_python=$(command -v python3.9 || command -v python3) || {
    echo '需要Python 3.9或更新版本，未修改服务。' >&2; exit 1;
}
"$task_python" -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)'

install_files() {
    if [ -x "$task_service" ] && "$task_service" status >/dev/null 2>&1; then
        echo '7.1正在运行，请先停止服务再更新文件。' >&2
        exit 1
    fi
    # Compile the complete set before replacing any installed module.
    for task_file in "$task_root"/src/srunfusion*.py; do
        "$task_python" -c 'import sys; compile(open(sys.argv[1],"rb").read(),sys.argv[1],"exec")' "$task_file"
    done
    mkdir -p /root/srunfusion /etc/srunfusion
    chmod 700 /root/srunfusion /etc/srunfusion
    for task_file in "$task_root"/src/srunfusion*.py; do
        cp "$task_file" "/root/srunfusion/${task_file##*/}"
        chmod 600 "/root/srunfusion/${task_file##*/}"
    done
    cp "$task_root/packaging/srunfusion.init" "$task_service"
    chmod 755 "$task_service"
    if [ ! -f /etc/srunfusion/config.json ] && [ -f /root/srun/srun.conf ]; then
        "$task_python" /root/srunfusion/srunfusion.py import-legacy
    fi
    echo '7.1文件已安装，原拨号服务保持。用 srunfusion.py config 配置账号及分流。'
}

snapshot_service() {
    task_snapshot_service=$1
    task_snapshot_prefix=$2
    for task_flag in enabled running; do
        task_value=0
        task_check=$task_flag
        [ "$task_flag" != running ] || task_check=status
        if [ -x "$task_snapshot_service" ] && "$task_snapshot_service" "$task_check" >/dev/null 2>&1; then
            task_value=1
        fi
        echo "$task_value" > "$task_backup/$task_snapshot_prefix-$task_flag"
    done
}

case "$task_action" in
    install) install_files ;;
    activate)
        [ -x "$task_service" ] && [ -f /etc/srunfusion/config.json ]
        if "$task_service" status >/dev/null 2>&1; then
            echo '7.1已在运行，未重复切换。' >&2
            exit 1
        fi
        task_profiles=$("$task_python" -c 'import sys; sys.path.insert(0,"/root/srunfusion"); from srunfusion_core import load_config; c=load_config("/etc/srunfusion/config.json"); p=[p for p in c["profiles"] if p["enabled"]]; sys.exit("请先启用至少一个账号及LAN共享/分流；未停旧服务。") if not p or c.get("routing",{}).get("enabled") is not True else print(len(p))')
        "$task_python" "$task_root/packaging/preflight.py" /etc/srunfusion/config.json
        task_backup=/root/srunfusion-backup-$(date +%Y%m%d-%H%M%S)-$$
        mkdir -m 700 "$task_backup"
        cp /etc/srunfusion/config.json "$task_backup/config.json"
        [ ! -f "$task_old_service" ] || cp "$task_old_service" "$task_backup/srun-pppoe.init"
        [ ! -f /root/srun/srun.py ] || cp /root/srun/srun.py "$task_backup/srun.py"
        snapshot_service "$task_old_service" old
        snapshot_service "$task_service" new
        cp "$0" "$task_backup/recovery.sh"
        echo "$task_backup" > "$task_marker"
        task_wait_limit=$((120 + task_profiles * 35))
        task_recovery_after=$((task_wait_limit + 40))
        task_started=$("$task_python" -c 'import time; print(time.monotonic())')
        # nohup plus a copied recovery script survives a lost SSH terminal.
        nohup sh "$task_backup/recovery.sh" _recover "$task_backup" "$task_recovery_after" </dev/null >"$task_backup/recovery.log" 2>&1 &
        task_guard=$!
        task_pending=1
        task_exit() {
            if [ "$task_pending" = 1 ]; then
                task_pending=0
                recover
            fi
        }
        trap task_exit 0
        trap 'exit 1' HUP INT TERM
        echo '开始切换：正常停止旧PPPoE，Wi-Fi配置保持。'
        if [ -x "$task_old_service" ]; then
            "$task_old_service" stop
            "$task_old_service" disable
        fi
        "$task_service" enable
        rm -f /var/run/srunfusion/status.json
        "$task_service" start
        task_wait=0
        while [ "$task_wait" -lt "$task_wait_limit" ]; do
            if "$task_python" -c 'import json,os,sys; c=json.load(open("/etc/srunfusion/config.json")); s=json.load(open("/var/run/srunfusion/status.json")); p=[p for p in c["profiles"] if p["enabled"]]; rows=s.get("sessions",[]); pid=int(s.get("pid",0)); os.kill(pid,0); cmd=open("/proc/%d/cmdline"%pid,"rb").read().split(b"\0"); v6=c.get("ipv6",{}).get("mode","off"); dns=c.get("dns",{}).get("enabled",False); ok=(s.get("state")=="online" and s.get("time",{}).get("synchronized") is True and float(s.get("updated_monotonic",0))>=float(sys.argv[1]) and b"/root/srunfusion/srunfusion.py" in cmd and b"daemon" in cmd and len(rows)==len(p) and {r.get("id") for r in rows}=={profile["id"] for profile in p} and all(r.get("up") for r in rows) and s.get("routing",{}).get("load_balance") is True and (v6=="off" or s.get("ipv6",{}).get("state")=="applied") and (not dns or s.get("dns",{}).get("state")=="applied")); sys.exit(0 if ok else 1)' "$task_started" 2>/dev/null; then
                : > "$task_backup/committed"
                task_pending=0
                kill "$task_guard" 2>/dev/null || true
                trap - 0 HUP INT TERM
                echo '7.1全部已启用账号在线且真实校时通过，开机自启已启用。'
                exit 0
            fi
            sleep 2
            task_wait=$((task_wait+2))
        done
        echo '候选未完成上线，按切换前状态恢复旧服务。' >&2
        exit 1
        ;;
    rollback)
        [ -f "$task_marker" ] || { echo '没有本安装器的切换记录，未改服务。' >&2; exit 1; }
        task_backup=$(cat "$task_marker")
        case "$task_backup" in /root/srunfusion-backup-*) ;; *) exit 1 ;; esac
        [ -d "$task_backup" ] || exit 1
        rm -f "$task_backup/committed"
        if [ -d "$task_backup/recovering" ]; then
            rmdir "$task_backup/recovering"
        fi
        recover
        echo '已按切换前状态恢复旧服务，7.1文件和私有配置保留。'
        ;;
    *) echo '用法: install.sh install|activate|rollback' >&2; exit 2 ;;
esac
