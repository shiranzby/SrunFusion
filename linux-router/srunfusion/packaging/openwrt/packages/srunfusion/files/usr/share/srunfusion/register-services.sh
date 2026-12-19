#!/bin/sh
# Register the package's own service links without starting or enabling them.
root="${IPKG_INSTROOT:-}"
root="${root%/}"
for service in srunfusion-pppoe srunfusion-wifi; do
	link="${root}/etc/init.d/$service"
	target="../../usr/share/srunfusion/init.d/$service"
	old_target="/usr/share/srunfusion/init.d/$service"
	if [ -e "$link" ] || [ -L "$link" ]; then
		existing="$(readlink "$link")"
		[ "$existing" = "$target" ] || [ "$existing" = "$old_target" ] || {
			printf 'Srun service path is already in use: %s\n' "$link" >&2
			exit 1
		}
	fi
done
mkdir -p "${root}/etc/init.d" || exit 1
for service in srunfusion-pppoe srunfusion-wifi; do
	link="${root}/etc/init.d/$service"
	[ -L "$link" ] || ln -s "../../usr/share/srunfusion/init.d/$service" "$link" || exit 1
done
enabled_state="/tmp/.srunfusion-upgrade-enabled"
if [ -z "$root" ] && [ -f "$enabled_state" ]; then
	now_ts="$(date +%s 2>/dev/null || echo 0)"
	case "$now_ts" in ''|*[!0-9]*) now_ts=0 ;; esac
	while read -r saved_ts saved_svc; do
		case "$saved_ts" in ''|*[!0-9]*) saved_ts=0 ;; esac
		diff_ts="$((now_ts - saved_ts))"
		case "$saved_svc" in
			srunfusion-pppoe|srunfusion-wifi)
				if [ "${PKG_UPGRADE:-0}" = 1 ] || { [ "$diff_ts" -ge 0 ] && [ "$diff_ts" -le 120 ]; }; then
					"/etc/init.d/$saved_svc" enable >/dev/null 2>&1 || :
				fi
				;;
		esac
	done < "$enabled_state"
	rm -f "$enabled_state"
fi
if [ -z "$root" ] && command -v uci >/dev/null 2>&1 && [ -f /etc/config/firewall ]; then
	fw_path="$(uci -q get firewall.srunfusion.path 2>/dev/null || true)"
	if [ -z "$fw_path" ] || [ "$fw_path" = "/usr/share/srunfusion/firewall.include" ]; then
		uci -q set firewall.srunfusion=include &&
			uci -q set firewall.srunfusion.type='script' &&
			uci -q set firewall.srunfusion.path='/usr/share/srunfusion/firewall.include' &&
			uci -q set firewall.srunfusion.reload='1' &&
			uci -q commit firewall || :
	fi
fi
