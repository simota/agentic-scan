#!/usr/bin/env python3
"""Three development compatibility fixtures requested after the index isolation fix."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--script', type=Path, required=True)
parser.add_argument('--out', type=Path, required=True)
args = parser.parse_args()
out = args.out.resolve()
out.mkdir(exist_ok=False)
original = args.script.resolve()
source = original.read_bytes()
source_sha = hashlib.sha256(source).hexdigest()
snapshot_script = out / 'shared-snapshot.py'
snapshot_script.write_bytes(source)
env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
           GIT_AUTHOR_NAME='Index Compatibility Fixture',
           GIT_AUTHOR_EMAIL='fixture@example.invalid',
           GIT_COMMITTER_NAME='Index Compatibility Fixture',
           GIT_COMMITTER_EMAIL='fixture@example.invalid',
           GIT_AUTHOR_DATE='2001-01-01T00:00:00+00:00',
           GIT_COMMITTER_DATE='2001-01-01T00:00:00+00:00',
           PYTHONDONTWRITEBYTECODE='1')


def file_state(path):
    info = path.lstat()
    return {'mode': stat.S_IMODE(info.st_mode), 'mtime_ns': info.st_mtime_ns,
            'kind': 'symlink' if stat.S_ISLNK(info.st_mode) else
                    'file' if stat.S_ISREG(info.st_mode) else 'directory',
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()
                      if stat.S_ISREG(info.st_mode) else None,
            'link': os.readlink(path) if stat.S_ISLNK(info.st_mode) else None}


def tree_state(roots):
    result = {}
    for label, root in roots.items():
        for path in [root, *sorted(root.rglob('*'))]:
            result[label + '/' + str(path.relative_to(root))] = file_state(path)
    return result


source_before = file_state(original)
rows = []
for case in ('linked-worktree-split', 'sha256-sparse', 'index-v4-split'):
    with tempfile.TemporaryDirectory(prefix=case + '-', dir=out) as temporary:
        directory = Path(temporary)
        main = directory / 'main'
        main.mkdir()
        commands = []
        case_env = {**env, 'TMPDIR': str(directory)}

        def git(repo, *arguments):
            command = ['git', '-C', str(repo), *map(str, arguments)]
            result = subprocess.run(command, env=case_env, capture_output=True, timeout=15)
            commands.append({'argv': command, 'exit_code': result.returncode,
                             'stdout': result.stdout.decode('utf-8', 'backslashreplace'),
                             'stderr': result.stderr.decode('utf-8', 'backslashreplace')})
            if result.returncode:
                raise RuntimeError(commands[-1])
            return result.stdout

        options = ['--object-format=sha256'] if case == 'sha256-sparse' else []
        git(main, 'init', '-q', '-b', 'main', *options)
        path = 'included/a.txt' if case == 'sha256-sparse' else 'src/component/a.txt'
        keeper = 'included/keeper.txt' if case == 'sha256-sparse' else 'src/component/keeper.txt'
        for name, contents in {path: 'one\ntwo\nthree\n', keeper: 'keep\n',
                               'excluded/other.txt': 'outside\n'}.items():
            target = main / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(contents)
        git(main, 'add', '.')
        git(main, 'commit', '-qm', 'base')
        repo = main
        if case == 'linked-worktree-split':
            repo = directory / 'linked'
            git(main, 'worktree', 'add', '-q', '-b', 'feature', repo)
            git(repo, 'config', 'core.splitIndex', 'true')
            git(repo, 'update-index', '--split-index')
        elif case == 'sha256-sparse':
            git(repo, 'sparse-checkout', 'init', '--cone', '--sparse-index')
            git(repo, 'sparse-checkout', 'set', 'included')
        else:
            git(repo, 'config', 'index.version', '4')
            git(repo, 'config', 'core.splitIndex', 'true')
            git(repo, 'update-index', '--index-version=4', '--split-index')
        git(repo, 'rm', '--', path)
        (repo / path).write_text('one\nchanged two\nthree\n')
        if case == 'index-v4-split':
            git(repo, 'update-index', '--index-version=4', '--split-index')
        git_dir = Path(os.fsdecode(git(repo, 'rev-parse', '--absolute-git-dir').rstrip(b'\n')))
        common_value = Path(os.fsdecode(git(repo, 'rev-parse', '--git-common-dir').rstrip(b'\n')))
        common_dir = (repo / common_value).resolve()
        split_value = os.fsdecode(git(repo, 'rev-parse', '--shared-index-path').rstrip(b'\n'))
        split = (repo / split_value).resolve() if split_value else None
        sparse_listing = git(repo, 'ls-files', '--sparse', '-v', '--stage').decode()
        index_version = int.from_bytes((git_dir / 'index').read_bytes()[4:8], 'big')
        evidence = {'git_dir': str(git_dir), 'common_dir': str(common_dir),
                    'shared_index_path': str(split) if split else None,
                    'index_version': index_version,
                    'shared_index_version': int.from_bytes(split.read_bytes()[4:8], 'big') if split else None,
                    'index_listing_before_measurement': sparse_listing}
        if case == 'linked-worktree-split':
            assert split is not None and git_dir != common_dir
        elif case == 'sha256-sparse':
            assert b'sha256' in git(repo, 'rev-parse', '--show-object-format')
            assert 'S 040000 ' in sparse_listing
        else:
            assert index_version == 4 and split is not None
            assert evidence['shared_index_version'] == 4
        roots = {'main_repository': main}
        if repo != main:
            roots['linked_worktree'] = repo
        before = tree_state(roots)
        command = [sys.executable, str(snapshot_script), 'scope', str(repo),
                   '--base', 'HEAD', '--worktree', '--out', str(directory / 'scope.json')]
        result = subprocess.run(command, env=case_env, capture_output=True, timeout=30)
        after = tree_state(roots)
        scope_path = directory / 'scope.json'
        document = json.loads(scope_path.read_bytes()) if scope_path.exists() else None
        files = document.get('files', []) if document else []
        expected = {'path': path, 'status': 'modified', 'changed': [[2, 2]],
                    'added_lines': 1, 'removed_lines': 1, 'binary': False}
        matches = len(files) == 1 and all(files[0].get(key) == value for key, value in expected.items())
        changed = {key: {'before': before.get(key), 'after': after.get(key)}
                   for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
        rows.append({'case': case, 'command': command, 'source_sha256': source_sha,
                     'index_evidence': evidence, 'scope_exit': result.returncode,
                     'stdout': result.stdout.decode('utf-8', 'backslashreplace'),
                     'stderr': result.stderr.decode('utf-8', 'backslashreplace'),
                     'document': document, 'expected_file': expected,
                     'scope_matches': matches, 'source_worktree_metadata_unchanged': not changed,
                     'changed_paths': changed, 'paths_observed': len(before),
                     'setup_commands': commands,
                     'passed': result.returncode == 0 and matches and not changed})
        (out / 'results.json').write_text(json.dumps(rows, ensure_ascii=False, indent=2) + '\n')

summary = {'source_sha256': source_sha, 'source_file_unchanged': file_state(original) == source_before,
           'python': sys.version,
           'git_version': subprocess.run(['git', '--version'], capture_output=True, text=True).stdout.strip(),
           'cases': [{key: row[key] for key in ('case', 'scope_exit', 'scope_matches',
                                              'source_worktree_metadata_unchanged', 'passed')}
                     for row in rows]}
(out / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
print(json.dumps(summary, ensure_ascii=False, indent=2))
sys.exit(0 if summary['source_file_unchanged'] and all(row['passed'] for row in rows) else 1)
