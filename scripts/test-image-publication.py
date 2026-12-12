"""Exercise semver runtime publication conditions without a registry."""
import os
from pathlib import Path
import subprocess
import tempfile
root = Path(__file__).resolve().parents[1]
source = (root / '.github/workflows/package.yml').read_text()
start = source.index('          test "$(docker image inspect "$QUALIFIED_REF"')
end = source.index('\n      - name: Verify anonymous access', start)
publish_block = source[start:end]
publish_fake = r'''
docker() {
  case "$1 $2" in
    'image inspect')
      if [[ "$*" == *org.opencontainers.image.revision* ]]; then printf '%s\n' "$IMAGE_REVISION";
      else printf '%s\n' "$IMAGE_ID"; fi ;;
    'push '*) printf 'push\n' >> "$CALLS"; printf '%s: digest: %s size: 1\n' "$VERSION_TAG" "$PUSH_DIGEST" ;;
    'buildx imagetools') printf '%s\n' "$PUSH_DIGEST" ;;
    *) : ;;
  esac
}
'''
with tempfile.TemporaryDirectory() as directory:
    revision = 'a' * 40
    qualified = 'sha256:' + 'c' * 64
    unexpected = 'sha256:' + 'd' * 64
    for name, image_revision, image_id, push_digest, success, pushed in [
        ('qualified', revision, qualified, qualified, True, True),
        ('wrong-revision', revision + '0', qualified, qualified, False, False),
        ('wrong-local-index', revision, unexpected, qualified, False, False),
        ('wrong-pushed-index', revision, qualified, unexpected, False, True),
    ]:
        calls = Path(directory)/('calls-'+name)
        output = Path(directory)/('output-'+name)
        result = subprocess.run(['bash','-euo','pipefail','-c',publish_fake+publish_block],
            env=dict(os.environ,IMAGE_REVISION=image_revision,IMAGE_ID=image_id,
                     GITHUB_SHA=revision,GITHUB_REPOSITORY='example/aiuditor',QUALIFIED_REF='aiuditor:ci-1-1',
                     QUALIFIED_ID=qualified,RUNNER_TEMP=directory,GH_TOKEN='fixture-only',
                     GITHUB_ACTOR='fixture',PUSH_DIGEST=push_digest,VERSION_TAG='v0.1.2',
                     GITHUB_OUTPUT=str(output),GITHUB_STEP_SUMMARY=str(Path(directory)/'summary'),
                     CALLS=str(calls)),
            cwd=directory,capture_output=True,text=True)
        assert (result.returncode==0)==success,(name,result.stderr)
        assert calls.exists()==pushed,(name,result.stdout,result.stderr)
        assert output.exists() == (success and pushed), name
print('Semver runtime publication passed qualification, source and index identity cases')