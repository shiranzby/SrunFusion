"""Exercise the distributed file after moving and renaming it into isolation."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]


class StandaloneTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.script = self.root / 'renamed launcher.py'
        shutil.copyfile(ROOT / 'dist/SrunFusion_1.0.0_linux_python.py', self.script)
        self.environment = dict(os.environ, PYTHONIOENCODING='utf8', PYTHONDONTWRITEBYTECODE='1')

    def run_file(self, *args, input=None, environment=None):
        return subprocess.run([sys.executable, '-I', '-X', 'utf8', str(self.script), *args], cwd=self.root,
            input=input, capture_output=True, text=True, encoding='utf8', timeout=10,
            env=environment or self.environment)

    def test_release_contains_exactly_one_python_file(self):
        with zipfile.ZipFile(ROOT / 'dist/SrunFusion-1.0.0.zip') as archive:
            self.assertEqual([name for name in archive.namelist() if name.endswith('.py')],
                             ['SrunFusion-1.0.0/SrunFusion_1.0.0_linux_python.py'])

    def test_renamed_file_help_and_default_d_style_menu_need_no_modules(self):
        help_result = self.run_file('--help')
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn('单文件版', help_result.stdout)
        result = self.run_file('--config', str(self.root / 'missing.json'), input='0\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in ('1) 启动连接', '2) 断开连接', '5) 监控面板', '6) 安装开机自启',
                     '7) 卸载服务', '8) 设置时间', '9) 重新连接'):
            self.assertIn(text, result.stdout)
        self.assertEqual(list(self.root.glob('*.py')), [self.script])
        self.assertFalse((self.root / '__pycache__').exists())

    def test_pd_callback_uses_same_renamed_file_before_config_and_linux_lock(self):
        path = self.root / 'lease.json'
        environment = dict(self.environment, SRUNFUSION_PD_STATE=str(path),
                           PREFIXES='2001:db8:10::/56,120,240', VALID='240', PREFERRED='120')
        result = self.run_file('pd-callback', 'ppp10', 'bound', environment=environment)
        self.assertEqual(result.returncode, 0, result.stderr)
        lease = json.loads(path.read_text())
        self.assertEqual(lease['interface'], 'ppp10')
        self.assertEqual(lease['reason'], 'bound')
        self.assertEqual(lease['valid'], '240')
        self.assertEqual(len(list(self.root.rglob('*.py'))), 1)

    def test_non_terminal_monitor_returns_without_taking_daemon_lock(self):
        result = self.run_file('monitor', '--config', str(self.root / 'missing.json'), input='')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('面板需要交互终端', result.stdout)


if __name__ == '__main__':
    unittest.main()
