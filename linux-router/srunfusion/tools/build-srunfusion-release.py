"""Generate a standalone script and a credential-free release archive."""
from pathlib import Path
import ast
import hashlib
import json
import shutil
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MODULES = ['srunfusion_core', 'srunfusion_time', 'srunfusion_routing', 'srunfusion_ipv6',
           'srunfusion_openclash', 'srunfusion_dns',
           'srunfusion_terminal', 'srunfusion_service', 'srunfusion_config', 'srunfusion_wifi',
           'srunfusion_portal', 'srunfusion_wireless']


def build(destination=None):
    sources = {name: (ROOT / 'src' / (name + '.py')).read_text(encoding='utf8') for name in MODULES}
    entry = (ROOT / 'src/srunfusion.py').read_text(encoding='utf8')
    for name, source in dict(sources, entry=entry).items():
        ast.parse(source, feature_version=(3, 9))
    standalone = ('#!/usr/bin/env python3\n'
                  '# -*- coding: utf-8 -*-\n'
                  '# Generated SrunFusion; edit the modular sources and rebuild.\n'
                  'SRUNFUSION_SINGLE_FILE = True\n'
                  'import sys as _sfsys, types as _sftypes\n'
                  '_sfsys.dont_write_bytecode = True\n'
                  '_sfsources = {}\n' + ''.join(
                      '# ---- ' + name + ' ----\n_sfsources[' + repr(name) + '] = (\n' +
                      ''.join('    ' + repr(line) + '\n' for line in source.splitlines(keepends=True)) + ')\n'
                      for name, source in sources.items()) +
                  'for _sfname, _sfsource in _sfsources.items():\n'
                  '    _sfmodule = _sftypes.ModuleType(_sfname)\n'
                  '    _sfmodule.__file__ = __file__ + ":" + _sfname\n'
                  '    _sfsys.modules[_sfname] = _sfmodule\n'
                  '    exec(compile(_sfsource, _sfmodule.__file__, "exec"), _sfmodule.__dict__)\n'
                  '_sfentry = (\n' + ''.join('    ' + repr(line) + '\n' for line in entry.splitlines(keepends=True)) + ')\n'
                  'exec(compile(_sfentry, __file__ + ":entry", "exec"), globals())\n')
    ast.parse(standalone, feature_version=(3, 9))
    generated = ROOT / 'dist/SrunFusion_1.0.2_linux_python.py'
    generated.parent.mkdir(exist_ok=True)
    generated.write_text(standalone, encoding='utf8', newline='\n')
    release = ROOT / 'dist/SrunFusion-1.0.2'
    # This is the verified generated directory, never a source/user directory.
    if release.is_symlink() or release.resolve().parent != (ROOT / 'dist').resolve():
        raise ValueError('Unexpected generated release path')
    if release.exists():
        shutil.rmtree(release)
    release.mkdir()
    shutil.copyfile(generated, release / generated.name)
    guide = ROOT / 'docs/SRUNFUSION_USER_GUIDE.md'
    if guide.exists():
        shutil.copyfile(guide, release / '使用说明.md')
    config = ROOT / 'packaging/config.example.json'
    if config.exists():
        shutil.copyfile(config, release / config.name)
    manifest = {'version': '1.0.2', 'distribution': 'single-python-file', 'credentials_included': False,
                'files': {str(path.relative_to(release)).replace('\\', '/'): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in release.rglob('*') if path.is_file() and path.name != 'manifest.json'}}
    assert [path.name for path in release.rglob('*.py')] == ['SrunFusion_1.0.2_linux_python.py']
    (release / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
    archive = ROOT / 'dist/SrunFusion-1.0.2.zip'
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as stream:
        for path in sorted(release.rglob('*')):
            if path.is_file():
                name = 'SrunFusion-1.0.2/' + str(path.relative_to(release)).replace('\\', '/')
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                stream.writestr(info, path.read_bytes())
    with zipfile.ZipFile(archive) as stream:
        assert [name for name in stream.namelist() if name.endswith('.py')] == ['SrunFusion-1.0.2/SrunFusion_1.0.2_linux_python.py']
    if destination:
        shutil.copyfile(archive, destination)
    return {'standalone': str(generated), 'standalone_sha256': hashlib.sha256(generated.read_bytes()).hexdigest(),
            'archive': str(archive), 'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest()}


if __name__ == '__main__':
    print(json.dumps(build(), ensure_ascii=False))
