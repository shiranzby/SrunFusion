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
