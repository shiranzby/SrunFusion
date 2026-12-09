"""Cross-compile dependency-free native releases and inspect their ELF headers."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [
    ('linux-mipsle-softfloat', 'mipsle', {'GOMIPS': 'softfloat'}, 1, 1, 8),
    ('linux-mips-softfloat', 'mips', {'GOMIPS': 'softfloat'}, 1, 2, 8),
    ('linux-arm-5', 'arm', {'GOARM': '5'}, 1, 1, 40),
    ('linux-arm-6', 'arm', {'GOARM': '6,softfloat'}, 1, 1, 40),
    ('linux-arm-7', 'arm', {'GOARM': '7,softfloat'}, 1, 1, 40),
    ('linux-arm64', 'arm64', {'GOARM64': 'v8.0'}, 2, 1, 183),
    ('linux-amd64', 'amd64', {'GOAMD64': 'v1'}, 2, 1, 62),
    ('linux-386', '386', {'GO386': 'softfloat'}, 1, 1, 3),
    ('linux-mips64-softfloat', 'mips64', {'GOMIPS64': 'softfloat'}, 2, 2, 8),
    ('linux-mips64le-softfloat', 'mips64le', {'GOMIPS64': 'softfloat'}, 2, 1, 8),
    ('linux-ppc64le', 'ppc64le', {'GOPPC64': 'power8'}, 2, 1, 21),
    ('linux-riscv64', 'riscv64', {'GORISCV64': 'rva20u64'}, 2, 1, 243),
    ('linux-loong64', 'loong64', {}, 2, 1, 258),
    ('linux-s390x', 's390x', {}, 2, 2, 22),
]


def inspect_elf(data):
    if data[:4] != b'\x7fELF':
        raise ValueError('Not an ELF binary')
    bits, endian = data[4], data[5]
    prefix = '<' if endian == 1 else '>'
    machine = struct.unpack_from(prefix + 'H', data, 18)[0]
    if bits == 1:
        offset = struct.unpack_from(prefix + 'I', data, 28)[0]
        size, count = struct.unpack_from(prefix + 'HH', data, 42)
    else:
        offset = struct.unpack_from(prefix + 'Q', data, 32)[0]
        size, count = struct.unpack_from(prefix + 'HH', data, 54)
    kinds = [struct.unpack_from(prefix + 'I', data, offset + i * size)[0] for i in range(count)]
    return {'elf_class': bits, 'byte_order': endian, 'machine': machine,
            'has_interpreter': 3 in kinds, 'has_dynamic_segment': 2 in kinds}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--targets', nargs='*')
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args()
    go = shutil.which('go') or r'C:\Program Files\Go\bin\go.exe'
    release = ROOT / 'dist/SrunFusion-Native-1.0.3'
    release.mkdir(parents=True, exist_ok=True)
    selected = [row for row in TARGETS if not args.targets or row[0] in args.targets]
    if args.targets and len(selected) != len(set(args.targets)):
        raise ValueError('Unknown target requested')
    records = []
    source_files = {str(path.relative_to(ROOT / 'native')): hashlib.sha256(path.read_bytes()).hexdigest()
                    for path in (ROOT / 'native').glob('*.go') if not path.name.endswith('_test.go')}
    fingerprint = hashlib.sha256(json.dumps(source_files, sort_keys=True).encode()).hexdigest()
    def build(row):
        name, arch, options, bits, endian, machine = row
        directory = release / name
        directory.mkdir(exist_ok=True)
        environment = dict(os.environ, CGO_ENABLED='0', GOOS='linux', GOARCH=arch)
        for key in ['GOARM', 'GOARM64', 'GOMIPS', 'GOMIPS64', 'GO386', 'GOAMD64', 'GOPPC64', 'GORISCV64']:
            environment.pop(key, None)
        environment.update(options)
        path = directory / 'SrunFusion'
        command = [go, 'build', '-trimpath', '-buildvcs=false', '-tags=netgo,osusergo', '-ldflags=-s -w -buildid=', '-o', str(path), '.']
        result = subprocess.run(command, cwd=ROOT / 'native', env=environment, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(name + ': ' + result.stderr[:1500])
        data = path.read_bytes()
        elf = inspect_elf(data)
        assert (elf['elf_class'], elf['byte_order'], elf['machine']) == (bits, endian, machine)
        assert not elf['has_interpreter'] and not elf['has_dynamic_segment']
        record = {'target': name, 'goarch': arch, 'options': options, 'cgo_enabled': False,
                  'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(), **elf,
                  'source_fingerprint': fingerprint,
                  'execution_status': 'cross-compiled-not-device-verified'}
        archive = release / ('SrunFusion_1.0.3_' + name.replace('linux-', 'linux_') + '.tar.gz')
        with tarfile.open(archive, 'w:gz') as stream:
            info = tarfile.TarInfo('SrunFusion'); info.size = len(data); info.mode = 0o755
            import io
            stream.addfile(info, io.BytesIO(data))
        record['archive_bytes'] = archive.stat().st_size
        (directory / 'build.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf8')
        return record
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for record in pool.map(build, selected):
            records.append(record)
            print(json.dumps({'target': record['target'], 'bytes': record['bytes'], 'static_elf': True}), flush=True)
    all_records = []
    for row in TARGETS:
        saved = release / row[0] / 'build.json'
        if saved.exists():
            all_records.append(json.loads(saved.read_text()))
    python_release = ROOT / 'dist/SrunFusion_1.0.3_linux_python.py'
    python_sha256 = hashlib.sha256(python_release.read_bytes()).hexdigest() if python_release.exists() else ''
    manifest = {'version': '1.0.3', 'go_version': subprocess.check_output([go, 'version'], text=True).strip(),
                'source_fingerprint': fingerprint, 'source_files_sha256': source_files,
                'python_reference_sha256': python_sha256,
                'runtime_dependencies': 'no Python, no cgo/libc shared libraries; requires firmware networking capabilities',
                'r3g_target': 'linux-mipsle-softfloat', 'targets': all_records,
                'excluded': {'loong64-abi1.0': 'requires a separately maintained old-world toolchain; not claimed'}}
    (release / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf8')


if __name__ == '__main__':
    main()
