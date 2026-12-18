"""Assign one immutable TEST version per main commit and release line."""

import os
from pathlib import Path
import re
import subprocess
import tomllib


VERSION = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')


def git_tags(*arguments):
    return subprocess.check_output(['git', 'tag', *arguments], text=True).splitlines()


def select_version(package_version, tags, at_commit):
    line = VERSION.fullmatch('v' + package_version)
    if line is None:
        raise ValueError('Expected a numeric package major.minor.patch')
    major, minor, _ = line.groups()
    prefix = f'v{major}.{minor}.'
    versions = {tag: int(tag.rsplit('.', 1)[1]) for tag in tags
                if tag.startswith(prefix) and VERSION.fullmatch(tag)}
    existing = sorted(versions.keys() & set(at_commit))
    if len(existing) > 1:
        raise ValueError('Main commit has multiple tags on its TEST release line')
    tag = existing[0] if existing else prefix + str(max(versions.values(), default=0) + 1)
    return tag, bool(existing)


def main():
    commit = os.environ['GITHUB_SHA']
    if (os.environ['GITHUB_REF'] != 'refs/heads/main'
            or not re.fullmatch(r'[a-f0-9]{40}', commit)):
        raise ValueError('Expected the main push commit')
    package = tomllib.loads(Path('pyproject.toml').read_text())['project']
    tag, exists = select_version(package['version'], git_tags(), git_tags('--points-at', commit))
    if not exists:
        repository = os.environ['GITHUB_REPOSITORY']
        subprocess.run(['gh', 'api', '--method', 'POST', f'repos/{repository}/git/refs',
                        '-f', f'ref=refs/tags/{tag}', '-f', f'sha={commit}', '--silent'], check=True)
    with Path(os.environ['GITHUB_OUTPUT']).open('a') as output:
        output.write(f'version={tag}\n')
    print(f'{tag} identifies TEST commit {commit}')


if __name__ == '__main__':
    main()
