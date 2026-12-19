#!/bin/sh
# An upgrade preserves the service links and boot selection.
if [ "${PKG_UPGRADE:-0}" = 1 ] || [ "${1:-}" = upgrade ]; then
	exit 0
fi
root="${IPKG_INSTROOT:-}"
root="${root%/}"
enabled_state="/tmp/.srunfusion-upgrade-enabled"
if [ -z "$root" ]; then
	rm -f "$enabled_state"
fi
for service in srunfusion-pppoe srunfusion-wifi; do
	link="${root}/etc/init.d/$service"
	target="$(readlink "$link")"
	[ "$target" = "../../usr/share/srunfusion/init.d/$service" ] ||
		[ "$target" = "/usr/share/srunfusion/init.d/$service" ] || continue
	if [ -z "$root" ]; then
		if "$link" enabled >/dev/null 2>&1; then
			printf '%s %s\n' "$(date +%s)" "$service" >> "$enabled_state"
		fi
		if "$link" running; then
			"$link" stop || exit 1
		fi
		"$link" disable || exit 1
	else
		rm -f -- "${root}/etc/rc.d/S99$service" "${root}/etc/rc.d/K10$service" || exit 1
	fi
	rm -f -- "$link" || exit 1
done
if [ -z "$root" ] && command -v uci >/dev/null 2>&1 && [ -f /etc/config/firewall ]; then
	fw_path="$(uci -q get firewall.srunfusion.path 2>/dev/null || true)"
	if [ "$fw_path" = "/usr/share/srunfusion/firewall.include" ]; then
		uci -q delete firewall.srunfusion && uci -q commit firewall || :
	fi
fi
