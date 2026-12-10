#!/usr/bin/env python3
"""Build OpenWrt opkg packages using the same gzip-tar layout as ipkg-build."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OPENWRT = ROOT / "packaging" / "openwrt"
OUTPUT = OPENWRT / "dist"
DEPENDENCIES = {
    "srunfusion": "python3-light, ppp, ppp-mod-pppoe, curl",
    "luci-app-srunfusion": "luci-base, luci-compat, luci-lib-nixio, luci-lib-jsonc, srunfusion",
}
NATIVE_DEPENDENCIES = {
    "srunfusion": "ppp, ppp-mod-pppoe, curl",
    "luci-app-srunfusion": "luci-base, luci-compat, luci-lib-nixio, luci-lib-jsonc, srunfusion",
}
NATIVE_ARCH_TARGETS = {
    "aarch64_cortex-a53": "linux-arm64",
    "aarch64_cortex-a72": "linux-arm64",
    "aarch64_generic": "linux-arm64",
    "arm_cortex-a7_neon-vfpv4": "linux-arm-7",
    "arm_cortex-a9_vfpv3-d16": "linux-arm-7",
    "arm_arm1176jzf-s_vfp": "linux-arm-6",
    "arm_xscale": "linux-arm-5",
    "mipsel_24kc": "linux-mipsle-softfloat",
    "mips_24kc": "linux-mips-softfloat",
    "mips64_octeonplus": "linux-mips64-softfloat",
    "mips64el": "linux-mips64le-softfloat",
    "x86_64": "linux-amd64",
    "i386_pentium4": "linux-386",
    "riscv64_riscv64": "linux-riscv64",
}
CONTROL_SCRIPTS = {
    "srunfusion": {
        "postinst": (
            '[ "${IPKG_NO_SCRIPT:-}" = 1 ] && exit 0\n'
            'exec /bin/sh "${IPKG_INSTROOT:-}/usr/share/srunfusion/register-services.sh" "$@"'
        ),
        "prerm": 'exec /bin/sh "${IPKG_INSTROOT:-}/usr/share/srunfusion/unregister-services.sh" "$@"',
    },
    "luci-app-srunfusion": {
        "postinst": (
            '[ "${IPKG_NO_SCRIPT:-}" = 1 ] && exit 0\n'
            '[ -n "${IPKG_INSTROOT:-}" ] && exit 0\n'
            'rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*\n'
            'rm -f /tmp/luci-modulecache/* /var/luci-modulecache/* 2>/dev/null || :\n'
            '/etc/init.d/rpcd reload >/dev/null 2>&1 || :'
        ),
    },
}


def gzip_tar(entries):
    """Build archives independent of build-host paths, timestamps, owners and modes."""
    result = io.BytesIO()
    with gzip.GzipFile(fileobj=result, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.GNU_FORMAT) as archive:
            for name, payload, mode in entries:
                info = tarfile.TarInfo("./" + name if name else ".")
                info.mode = mode
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                if payload is None:
                    info.type = tarfile.DIRTYPE
                    archive.addfile(info)
                else:
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
    return result.getvalue()


def _detect_runtime(source, runtime=None):
    if runtime in ("native", "python"):
        return runtime
    if source is not None and Path(source).is_file():
        with Path(source).open("rb") as stream:
            if stream.read(4) == b"\x7fELF":
                return "native"
    return "python"


def package_data(files, source=None, runtime="python"):
    entries = {}
    for path in files.rglob("*"):
        if not path.is_file():
            continue
        name = path.relative_to(files).as_posix()
        executable = (
            path.suffix == ".sh"
            or name.endswith("firewall.include")
            or "/init.d/" in name
            or name.startswith("etc/udhcpc.user.d/")
        )
        payload = path.read_bytes().replace(b"\r\n", b"\n")
        entries[name] = payload, 0o755 if executable else 0o644
    if source is not None:
        raw = Path(source).read_bytes()
        if runtime == "native":
            entries["usr/bin/srunfusion"] = raw, 0o755
        else:
            entries["usr/bin/srunfusion.py"] = raw.replace(b"\r\n", b"\n"), 0o755
    for name in list(entries):
        for parent in Path(name).parents:
            if parent != Path("."):
                entries.setdefault(parent.as_posix(), (None, 0o755))
    return gzip_tar((name, *values) for name, values in sorted(entries.items()))


def package_control(name, version, architecture, installed_size, runtime="python"):
    section = "luci" if name == "luci-app-srunfusion" else "net"
    deps = NATIVE_DEPENDENCIES[name] if runtime == "native" else DEPENDENCIES[name]
    metadata = (
        f"Package: {name}\nVersion: {version}\nArchitecture: {architecture}\n"
        f"Section: {section}\nPriority: optional\nMaintainer: shiran\nSource: srunfusion\n"
        f"License: CC-BY-NC-SA-4.0\nURL: https://github.com/shiranzby/SrunFusion\n"
        "Description: SrunFusion campus network client for Linux and OpenWrt\n"
        f"Installed-Size: {installed_size}\n"
        f"Depends: {deps}\n"
    ).encode("utf-8")
    entries = [("control", metadata, 0o644)]
    for kind, script in CONTROL_SCRIPTS[name].items():
        entries.append((kind, f"#!/bin/sh\n{script}\n".encode(), 0o755))
    return gzip_tar(entries)


def build_package(name, version, architecture, source, output=None, runtime=None):
    resolved_runtime = _detect_runtime(source, runtime)
    pkg_arch = "all" if name == "luci-app-srunfusion" else architecture
    target_dir = Path(OUTPUT if output is None else output)
    data = package_data(
        OPENWRT / "packages" / name / "files",
        source if name == "srunfusion" else None,
        runtime=resolved_runtime,
    )
    control = package_control(
        name, version, pkg_arch, len(gzip.decompress(data)), runtime=resolved_runtime
    )
    if name == "luci-app-srunfusion":
        pkg_file = f"SrunFusion_{version}_luci_{pkg_arch}.ipk"
    elif resolved_runtime == "python":
        pkg_file = f"SrunFusion_{version}_python_{pkg_arch}.ipk"
    else:
        pkg_file = f"SrunFusion_{version}_{pkg_arch}.ipk"
    destination = target_dir / pkg_file
    destination.write_bytes(gzip_tar((
        ("debian-binary", b"2.0\n", 0o644),
        ("data.tar.gz", data, 0o644),
        ("control.tar.gz", control, 0o644),
    )))
    return destination


def describe(path):
    return {"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "bytes": path.stat().st_size}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="1.0.3-1")
    parser.add_argument("--runtime", choices=("native", "python"), default="native")
    parser.add_argument("--architecture", default=None)
    parser.add_argument("--binary", default=None)
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()
    arch = args.architecture or ("aarch64_cortex-a53" if args.runtime == "native" else "all")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+~-]*", args.version):
        parser.error("invalid package version or architecture")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+~-]*", arch):
        parser.error("invalid package version or architecture")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    if args.runtime == "native":
        if args.binary:
            source = Path(args.binary)
        else:
            target = NATIVE_ARCH_TARGETS.get(arch)
            if not target:
                parser.error(f"unsupported OpenWrt architecture for Go native: {arch}")
            if not args.skip_build:
                subprocess.run(
                    [sys.executable, str(ROOT / "tools" / "build-srunfusion-native.py"), "--targets", target],
                    cwd=ROOT,
                    check=True,
                )
            source = ROOT / "dist" / "SrunFusion-Native-1.0.3" / target / "SrunFusion"
        if not source.is_file():
            parser.error(f"missing native binary: {source}")
    else:
        source = ROOT / "dist" / "SrunFusion_1.0.3_linux_python.py"
        if not args.skip_build:
            subprocess.run([sys.executable, str(ROOT / "tools" / "build-srunfusion-release.py")], cwd=ROOT, check=True)
        if not source.is_file():
            parser.error("build dist/SrunFusion_1.0.3_linux_python.py before using --skip-build")
    packages = [
        build_package(name, args.version, arch, source, runtime=args.runtime)
        for name in DEPENDENCIES
    ]
    manifest = {
        "version": args.version,
        "runtime": args.runtime,
        "architecture": arch,
        "source": describe(source),
        "packages": [describe(path) for path in packages],
    }
    output = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    (OUTPUT / f"manifest-{args.version}-{arch}-{args.runtime}.json").write_text(output, encoding="utf-8")
    if args.runtime == "python":
        (OUTPUT / f"manifest-{args.version}-{arch}.json").write_text(output, encoding="utf-8")
    print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
