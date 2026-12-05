#!/bin/sh
# An upgrade preserves the service links and boot selection.
if [ "${PKG_UPGRADE:-0}" = 1 ] || [ "${1:-}" = upgrade ]; then
	exit 0
fi
root="${IPKG_INSTROOT:-}"
root="${root%/}"
for service in srunfusion-pppoe srunfusion-wifi; do
	link="${root}/etc/init.d/$service"
	target="$(readlink "$link")"
	[ "$target" = "../../usr/share/srunfusion/init.d/$service" ] ||
		[ "$target" = "/usr/share/srunfusion/init.d/$service" ] || continue
	if [ -z "$root" ]; then
		if "$link" running; then
			"$link" stop || exit 1
		fi
		"$link" disable || exit 1
	else
		rm -f -- "${root}/etc/rc.d/S99$service" "${root}/etc/rc.d/K10$service" || exit 1
	fi
	rm -f -- "$link" || exit 1
done
