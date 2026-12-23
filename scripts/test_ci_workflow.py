"""The CI workflow and its required check agree on every job and package."""
import re
import unittest
from pathlib import Path

import yaml
from affected_packages import PACKAGES
from ci_result import ALWAYS, JOBS

WORKFLOWS = Path(__file__).resolve().parents[1] / '.github/workflows'


def workflow():
    return yaml.load((WORKFLOWS / 'ci.yml').read_text(), Loader=yaml.BaseLoader)


class Workflow(unittest.TestCase):
    def test_the_workflow_runs_exactly_the_jobs_the_check_knows(self):
        self.assertEqual(set(workflow()['jobs']), {*ALWAYS, *JOBS, 'result'})

    def test_the_check_waits_for_every_job_and_always_runs(self):
        result = workflow()['jobs']['result']
        self.assertEqual(set(result['needs']), {*ALWAYS, *JOBS})
        self.assertEqual(result['if'], 'always()')
        self.assertIn('python3 scripts/ci_result.py', [step.get('run') for step in result['steps']])

    def test_each_package_job_runs_for_its_own_package_only(self):
        jobs = workflow()['jobs']
        for name, package in JOBS.items():
            with self.subTest(job=name):
                job = jobs[name]
                self.assertEqual(job['needs'], 'plan')
                self.assertEqual(job['if'], f"contains(fromJSON(needs.plan.outputs.packages), '{package}')")
                self.assertEqual(job['env']['PACKAGES'], package)

    def test_every_package_has_a_job(self):
        self.assertEqual(set(JOBS.values()), set(PACKAGES))

    def test_naapp_lib_shards_are_a_path_and_everything_else(self):
        job = workflow()['jobs']['naapp-lib']
        shards = [entry['tests'] for entry in job['strategy']['matrix']['include']]
        self.assertEqual(len(shards), 2)
        path = next(shard for shard in shards if not shard.startswith('--'))
        self.assertEqual(sorted(shards), sorted([path, f'--ignore={path}']))
        self.assertEqual(job['env']['NAAPP_LIB_TESTS'], '${{ matrix.tests }}')

    def test_every_test_job_keeps_its_per_test_results(self):
        for name, job in workflow()['jobs'].items():
            commands = [line.split() for step in job['steps'] for line in step.get('run', '').splitlines()]
            if not any(words[:2] == ['make', 'test'] or words[1:2] and words[0] == 'make'
                       and words[1].startswith('e2e-') for words in commands):
                continue
            with self.subTest(job=name):
                env = job.get('env', {})
                self.assertTrue('JUNIT_DIR' in env or '--junitxml=' in env.get('PYTEST_ADDOPTS', ''))
                uploads = [step for step in job['steps'] if step.get('uses', '').startswith('actions/upload-artifact@')]
                self.assertEqual(len(uploads), 1)
                self.assertEqual(uploads[0]['if'], 'always()')
                self.assertEqual(uploads[0]['with']['path'], 'junit/')

    def test_the_scripts_job_lints_the_scripts(self):
        steps = [step.get('run', '') for step in workflow()['jobs']['scripts']['steps']]
        self.assertIn('make lint-scripts', steps)
        makefile = (WORKFLOWS.parents[1] / 'Makefile').read_text()
        recipe = makefile.split('\nlint-scripts:', 1)[1].split('\n\n', 1)[0]
        self.assertIn('ruff check --select F,E9 scripts', recipe)

    def test_the_scripts_job_refuses_an_edit_to_a_released_migration(self):
        job = workflow()['jobs']['scripts']
        self.assertNotIn('if', job)
        checkout = next(step for step in job['steps'] if step.get('uses', '').startswith('actions/checkout'))
        self.assertEqual(checkout['with']['fetch-depth'], '0')
        self.assertEqual(checkout['with']['fetch-tags'], 'true')
        self.assertIn('make check-migrations', [step.get('run', '') for step in job['steps']])
        makefile = (WORKFLOWS.parents[1] / 'Makefile').read_text()
        recipe = makefile.split('\ncheck-migrations:', 1)[1].split('\n\n', 1)[0]
        self.assertIn('python3 scripts/check_migrations.py', recipe)

    def test_every_run_builds_locks_and_keeps_the_pypi_release_files(self):
        self.assertIn('release-files', ALWAYS)
        job = workflow()['jobs']['release-files']
        self.assertNotIn('if', job)
        runs = [step.get('run', '') for step in job['steps']]
        self.assertIn('python3 scripts/release_files.py build --out release-files', runs)
        (upload,) = [step for step in job['steps'] if step.get('uses', '').startswith('actions/upload-artifact@')]
        self.assertEqual(upload['with'], {'name': 'release-files', 'path': 'release-files/',
                                          'if-no-files-found': 'error'})

    def test_no_trigger_filters_by_path(self):
        for path in sorted(WORKFLOWS.glob('*.yml')):
            triggers = yaml.load(path.read_text(), Loader=yaml.BaseLoader)['on']
            for event, settings in (triggers.items() if isinstance(triggers, dict) else ()):
                with self.subTest(workflow=path.name, event=event):
                    self.assertFalse({'paths', 'paths-ignore'} & set(settings or {}))

    def test_the_test_workflow_starts_only_by_hand(self):
        self.assertEqual(set(workflow()['on']), {'workflow_dispatch'})

    def test_the_publishing_workflows_keep_their_triggers(self):
        def triggers(name):
            return yaml.load((WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader)['on']
        self.assertEqual(triggers('pypi-release.yml'), {'release': {'types': ['published']}})
        image = triggers('service-image-release.yml')
        self.assertEqual(set(image), {'push', 'workflow_dispatch'})
        self.assertEqual(set(image['push']), {'tags'})

    def test_the_full_check_runs_every_check_of_the_test_workflow(self):
        makefile = (WORKFLOWS.parents[1] / 'Makefile').read_text()
        recipe = makefile.split('\nrelease-checks:', 1)[1].split('\n\n', 1)[0]
        full_check = set(re.findall(r'\$\(MAKE\) ([\w-]+)', recipe))
        for name, job in workflow()['jobs'].items():
            if name in ('plan', 'result'):
                continue
            for step in job['steps']:
                for target in re.findall(r'\bmake ([\w-]+)', step.get('run', '')):
                    with self.subTest(job=name, target=target):
                        self.assertIn(target, full_check)
        self.assertIn('python3 scripts/release_files.py build --out', recipe)

    def test_every_job_runs_make_targets_at_the_repository_root(self):
        for name, job in workflow()['jobs'].items():
            for step in job['steps']:
                for line in step.get('run', '').splitlines():
                    words = line.split()
                    if words[:1] == ['make']:
                        with self.subTest(job=name, line=line):
                            self.assertNotIn('-C', words)
                            self.assertNotIn('working-directory', step)


if __name__ == '__main__':
    unittest.main()
