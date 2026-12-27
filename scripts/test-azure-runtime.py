"""Exercise the TEST tag allocator and mirror without real credentials."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
select_version = runpy.run_path(str(ROOT / 'scripts/allocate-test-version.py'))['select_version']
WORKFLOW = (ROOT / '.github/workflows/publish-azure-runtime.yml').read_text()
MIRROR = (ROOT / '.github/workflows/publish-azure-runtime-image.yml').read_text()
FIXTURE_DIGEST = 'sha256:' + 'a' * 64

MOCK_REGISTRY = r'''
source=ghcr.io/hyperme-sh/aiuditor/runtime
target=fixture.azurecr.io/aiuditor
az() {
  if [[ "$*" == 'acr show --name fixture' ]]; then
    printf '%s\n' '{"loginServer":"fixture.azurecr.io","roleAssignmentMode":"AbacRepositoryPermissions","adminUserEnabled":false}'
  elif [[ "$*" == 'acr login '* ]]; then
    printf 'token\n'
  else
    return 8
  fi
}
docker() {
  case "$1 $2 $3" in
    'login fixture.azurecr.io --username') read -r ignored;;
    'buildx imagetools inspect')
      if [[ "$4" == "$source:$VERSION_TAG" ]]; then
        printf '%s\n' "$DIGEST"
      elif [[ "$4" == "$source:latest" && "$STALE" == yes ]]; then
        printf 'sha256:%064d\n' 2
      elif [[ "$4" == "$source:latest" ]] || grep -Fxq "$4" "$CALLS"; then
        printf '%s\n' "$DIGEST"
      else
        case "$STATUS" in
          exact) printf '%s\n' "$DIGEST";;
          drift) printf 'sha256:%064d\n' 2;;
          missing) printf 'ERROR: %s: not found\n' "$4" >&2; return 1;;
          unauthorized) printf 'ERROR: authentication required\n' >&2; return 1;;
        esac
      fi ;;
    'buildx imagetools create')
      [[ "$5" == --tag && "$7" == "$source:$VERSION_TAG" ]] || return 9
      printf '%s\n' "$6" >> "$CALLS" ;;
    *) return 9;;
  esac
}
gh() { if [[ "$STALE" == yes ]]; then echo newer; else echo current; fi; }
export GITHUB_REPOSITORY=org/fixture GITHUB_SHA=current
export -f docker az gh
export source target
'''


class AzureRuntimeContract(unittest.TestCase):
    def test_tag_assignment_and_retry(self):
        tags = ['v0.1.2', 'v0.1.10', 'v0.1.9', 'v0.2.50', 'v0.1.99-rc.1', 'v0.1.010']
        self.assertEqual(select_version('0.1.5', tags, []), ('v0.1.11', False))
        self.assertEqual(select_version('0.1.5', tags, ['v0.1.9']), ('v0.1.9', True))
        self.assertEqual(select_version('0.3.0', tags, []), ('v0.3.1', False))
        with self.assertRaisesRegex(ValueError, 'multiple tags'):
            select_version('0.1.5', tags, ['v0.1.2', 'v0.1.9'])

    def test_one_main_push_workflow_mirrors_without_a_prior_run(self):
        triggers = WORKFLOW.split('permissions:', 1)[0]
        self.assertIn('branches: [main]', triggers)
        self.assertNotIn('workflow_dispatch', triggers)
        self.assertNotIn('workflow_run', triggers)
        self.assertNotIn('pull_request', triggers)
        self.assertIn('queue: max', WORKFLOW)
        self.assertIn('uses: ./.github/workflows/publish-azure-runtime-image.yml', WORKFLOW)
        self.assertIn("github.ref == 'refs/heads/main'", MIRROR)
        self.assertIn('environment: acr-runtime-release', MIRROR)
        self.assertIn('bash scripts/mirror-test-runtime.sh', MIRROR)
        self.assertIn('needs: [tag, ghcr]', WORKFLOW.split('  witness:', 1)[1])
        self.assertNotIn('gh release', WORKFLOW + MIRROR)

    def test_mirror_preserves_existing_versions_and_never_rolls_latest_back(self):
        tag = 'fixture.azurecr.io/aiuditor:v0.1.3'
        latest = 'fixture.azurecr.io/aiuditor:latest'
        for status, stale, success, copied in (
                ('exact', 'no', True, [latest]),
                ('missing', 'no', True, [tag, latest]),
                ('missing', 'yes', True, [tag]),
                ('drift', 'no', True, [latest]),
                ('unauthorized', 'no', False, [])):
            with self.subTest(status=status, stale=stale), tempfile.TemporaryDirectory() as directory:
                calls = Path(directory) / 'calls'
                calls.touch()
                result = subprocess.run(
                    ['bash', '-euo', 'pipefail', '-c',
                     MOCK_REGISTRY + '\nbash "$MIRROR_SCRIPT"'],
                    env=dict(os.environ, STATUS=status, STALE=stale, DIGEST=FIXTURE_DIGEST,
                             VERSION_TAG='v0.1.3', ACR_NAME='fixture', PUBLISH_TMP=directory,
                             CALLS=str(calls), GITHUB_STEP_SUMMARY=str(Path(directory) / 'summary'),
                             MIRROR_SCRIPT=str(ROOT / 'scripts/mirror-test-runtime.sh')),
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode == 0, success, result.stderr)
                self.assertEqual(calls.read_text().splitlines(), copied)


if __name__ == '__main__':
    unittest.main()
