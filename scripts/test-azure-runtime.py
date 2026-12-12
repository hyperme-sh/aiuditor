# Exercise registry version creation without any registry or Azure access.

from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / '.github/workflows/publish-azure-runtime.yml').read_text()
PUBLISH = (ROOT / '.github/workflows/publish-azure-runtime-image.yml').read_text()


class AzureRuntimeContract(unittest.TestCase):
    def test_publication_uses_the_qualified_image_for_the_requested_tag(self):
        trigger, jobs = WORKFLOW.split('\njobs:\n')
        qualify, publish = jobs.split('\n  publish:\n')
        self.assertIn('workflow_run:', trigger)
        self.assertIn('workflows: [Standalone package]', trigger)
        self.assertIn('  workflow_dispatch:', trigger)
        self.assertNotIn('pull_request', trigger)
        self.assertNotIn('test_run', trigger)
        self.assertIn('startsWith(github.event.workflow_run.head_branch,', qualify)
        self.assertIn('.head_sha == $sha', qualify)
        self.assertIn('.path == ".github/workflows/package.yml"', qualify)
        self.assertIn('.conclusion == "success"', qualify)
        self.assertIn('Qualified OCI', qualify)
        self.assertNotIn('packages: write', qualify)
        self.assertIn('uses: ./.github/workflows/publish-azure-runtime-image.yml', publish)
        self.assertIn('digest: ${{ needs.qualify.outputs.digest }}', publish)
        self.assertIn("github.event_name == 'workflow_run'", PUBLISH)
        self.assertIn("github.event_name == 'workflow_dispatch'", PUBLISH)
        self.assertIn('github.workflow_ref == format(', PUBLISH)
        self.assertIn('environment: acr-runtime-release', PUBLISH)
        self.assertNotIn('attestation', WORKFLOW + PUBLISH)
        self.assertNotIn('gh release', WORKFLOW + PUBLISH)

    def test_version_copy_distinguishes_missing_drift_and_provider_failure(self):
        definitions = PUBLISH.split('          manifest_digest() {\n', 1)[1]
        definitions = definitions.split('          [[ "$(manifest_digest "$source")"', 1)[0]
        script = textwrap.dedent('          manifest_digest() {\n' + definitions)
        # Some owners publish their own GHCR version before the Azure mirror.
        # The test only exercises the target creation function.
        script = script.partition('ensure_version "$source"')[0]
        mock = r'''
docker() {
  case "$1 $2 $3" in
    'buildx imagetools inspect')
      [[ "$6" == '{{printf "%s" .Manifest.Digest}}' ]] || return 8
      case "$STATUS" in
        exact) printf '%s\n' "$DIGEST";;
        drift) printf 'sha256:%064d\n' 2;;
        missing) printf 'ERROR: %s: not found\n' "$4" >&2; return 1;;
        unauthorized) printf 'ERROR: authentication required\n' >&2; return 1;;
      esac ;;
    'buildx imagetools create') printf '%s\n' "$*" > "$CALLS";;
    *) return 9;;
  esac
}
'''
        with tempfile.TemporaryDirectory() as temp:
            for status, success, copy in (
                    ('exact', True, False), ('drift', False, False),
                    ('missing', True, True), ('unauthorized', False, False)):
                with self.subTest(status=status):
                    calls = Path(temp) / status
                    result = subprocess.run(
                        ['bash', '-euo', 'pipefail', '-c',
                         mock + script + '\nensure_version "fixture.azurecr.io/test:v1.2.3"'],
                        env={'STATUS': status, 'DIGEST': 'sha256:' + 'a' * 64,
                             'DOCKER_CONFIG': temp, 'CALLS': str(calls)},
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    self.assertEqual(calls.exists(), copy)


if __name__ == '__main__':
    unittest.main()