"""Exercise moving-container publication conditions without a registry."""
import os
from pathlib import Path
import subprocess
import tempfile
root = Path(__file__).resolve().parents[1]
source = (root / '.github/workflows/package.yml').read_text()
# Execute the actual channel step: stale queued builds cannot publish, and a
# source/config mismatch cannot advance even when its commit is current main.
start = source.index('          current=$(gh api')
end = source.index('\n      - ', start)
channel_block = source[start:end]
channel_fake = r'''
gh() { printf '%s\n' "$LATEST_HEAD"; }
docker() {
  case "$1 $2" in
    'image inspect')
      if [[ "$*" == *org.opencontainers.image.revision* ]]; then printf '%s\n' "$IMAGE_REVISION";
      else printf '%s\n' "$IMAGE_ID"; fi ;;
    'push '*) printf 'push\n' >> "$CALLS"; printf 'test: digest: %s size: 1\n' "$PUSH_DIGEST" ;;
    'buildx imagetools') printf '%s\n' "$PUSH_DIGEST" ;;
    *) : ;;
  esac
}
'''
with tempfile.TemporaryDirectory() as directory:
    main = 'a' * 40
    other = 'b' * 40
    qualified = 'sha256:' + 'c' * 64
    unexpected = 'sha256:' + 'd' * 64
    for name, latest, revision, image_id, push_digest, success, pushed in [
        ('superseded', other, main, qualified, qualified, True, False),
        ('current-qualified', main, main, qualified, qualified, True, True),
        ('wrong-revision', main, other, qualified, qualified, False, False),
        ('wrong-local-index', main, main, unexpected, qualified, False, False),
        ('wrong-pushed-index', main, main, qualified, unexpected, False, True),
    ]:
        calls = Path(directory)/('calls-'+name)
        output = Path(directory)/('output-'+name)
        result = subprocess.run(['bash','-euo','pipefail','-c',channel_fake+channel_block],
            env=dict(os.environ,LATEST_HEAD=latest,IMAGE_REVISION=revision,IMAGE_ID=image_id,
                     GITHUB_SHA=main,GITHUB_REPOSITORY='example/aiuditor',QUALIFIED_REF='aiuditor:ci-1-1',
                     QUALIFIED_ID=qualified,RUNNER_TEMP=directory,GH_TOKEN='fixture-only',
                     GITHUB_ACTOR='fixture',PUSH_DIGEST=push_digest,GITHUB_OUTPUT=str(output),
                     GITHUB_STEP_SUMMARY=str(Path(directory)/'summary'),CALLS=str(calls)),
            cwd=directory,capture_output=True,text=True)
        assert (result.returncode==0)==success,(name,result.stderr)
        assert calls.exists()==pushed,(name,result.stdout,result.stderr)
        assert output.exists() == (success and pushed), name
print('Moving TEST channel passed current, stale, source and index identity cases')
