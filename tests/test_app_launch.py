"""Verify GUI launches configure both Chromium and subprocess networking."""

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SING_SCRIPT = Path(__file__).resolve().parents[1] / 'bin/sing'


class AppLaunchTest(unittest.TestCase):
    """Exercise the public app command against a fake macOS bundle."""

    def test_app_and_subprocess_receive_sing_proxy_settings(self):
        """Pass the Chromium flag and replace inherited proxy variables."""
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            app = home / 'Test App.app'
            executable = app / 'Contents/MacOS/Test App'
            executable.parent.mkdir(parents=True)
            helpers = home / 'helpers'
            helpers.mkdir()
            scripts = {
                helpers / 'nc': 'exit 0',
                helpers / 'defaults': 'echo "Test App"',
                helpers / 'pgrep': 'exit 1',
                executable: (
                    'printf "%s\\n" "$@" "${HTTP_PROXY-}" "${HTTPS_PROXY-}" "${ALL_PROXY-}" "${NO_PROXY-}" '
                    '"${http_proxy-}" "${https_proxy-}" "${all_proxy-}" "${no_proxy-}" > "$HOME/launch.tmp"\n'
                    'mv "$HOME/launch.tmp" "$HOME/launch.txt"'
                ),
            }
            for path, script in scripts.items():
                path.write_text(f'#!/bin/sh\n{script}\n')
                path.chmod(0o755)

            environment = {
                'HOME': temp_dir,
                'PATH': f'{helpers}{os.pathsep}{os.defpath}',
                'HTTPS_PROXY': 'http://old.example:8080',
                'https_proxy': 'http://old.example:8080',
                'no_proxy': '*',
            }
            result = subprocess.run(  # noqa: S603 - fixed repository script and fake bundle
                ['/bin/bash', str(SING_SCRIPT), 'app', str(app), '--test-argument'],
                env=environment, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            report = home / 'launch.txt'
            deadline = time.monotonic() + 5
            while not report.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(report.exists(), 'Fake app did not start')
            http_proxy = 'http://127.0.0.1:1080'
            proxy_environment = [http_proxy, http_proxy, 'socks5h://127.0.0.1:1080', 'localhost,127.0.0.1,::1']
            self.assertEqual(report.read_text().splitlines(), [
                f'--proxy-server={http_proxy}',
                '--proxy-bypass-list=localhost;127.0.0.1;::1',
                '--test-argument',
                *proxy_environment,
                *proxy_environment,
            ])
