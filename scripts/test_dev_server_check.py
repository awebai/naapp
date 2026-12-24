"""The dev-server check proves the fresh-clone path: it refuses an app
directory that holds a local .env, before it starts anything."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name('dev_server_check.py')


class LocalEnvFile(unittest.TestCase):
    def test_an_app_directory_with_a_local_env_file_is_refused_before_make_run(self):
        with tempfile.TemporaryDirectory() as root:
            app = Path(root, 'naapp', 'example')
            app.mkdir(parents=True)
            (app / '.env').write_text('')
            # A `make run` that would leave a mark if it were started.
            (app / 'Makefile').write_text('run:\n\ttouch started\n')
            result = subprocess.run(
                [sys.executable, str(SCRIPT), 'example'], cwd=root, capture_output=True, text=True, timeout=120
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertFalse((app / 'started').exists(), result.stderr)


if __name__ == '__main__':
    unittest.main()
