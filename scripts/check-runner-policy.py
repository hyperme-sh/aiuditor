"""Refuse unconditional private runners or a changed hosted-only public runner policy."""
from pathlib import Path
import re
import sys

SELECTOR = 'ubuntu-24.04'


def check(root):
    selectors = []
    directory = Path(root) / '.github/workflows'
    approved = directory / 'publish-azure-runtime-image.yml'
    for workflow in directory.glob('*.yml'):
        text = workflow.read_text()
        for line in text.splitlines():
            if re.match(r'\s*runs-on:', line):
                value = line.split(':', 1)[1].strip()
                if value != SELECTOR:
                    raise ValueError(f'{workflow.name}: public runner must be ubuntu-24.04')
                selectors.append(value)
        for called in re.findall(r'^\s+uses:\s*(\S+\.github/workflows/\S+)', text, re.M):
            if (workflow.name != 'publish-azure-runtime.yml'
                    or called != './.github/workflows/publish-azure-runtime-image.yml'
                    or not approved.is_file() or approved.is_symlink()):
                raise ValueError(f'{workflow.name}: reusable runner policy needs explicit review')
            # The same-commit local workflow is checked for hosted runners by
            # the same pass. Every other reusable workflow still fails closed.
    if not selectors:
        raise ValueError('No runner selectors found')


if __name__ == '__main__':
    check(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1])
    print('Public hosted-only runner selection verified')
