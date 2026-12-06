#!/usr/bin/env python3
"""Package/verify fixed CLI evaluation evidence without inspecting candidates."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import zlib

BUNDLE = Path(__file__).resolve().parent


def sha(path: Path) -> str:
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def load(path: Path):
    return json.loads(path.read_text())


def save(path: Path, value) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def files_under(root: Path):
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in list(dirs):
            item = Path(directory) / name
            if item.is_symlink():
                yield item
                dirs.remove(name)
        for name in files:
            yield Path(directory) / name


def verify_freeze(root: Path) -> dict:
    metadata = load(root / 'FREEZE.json')
    assert sha(root / 'FROZEN.sha256') == metadata['manifest_sha256']
    for line in (root / 'FROZEN.sha256').read_text().splitlines():
        expected, name = line.split('  ', 1)
        assert sha(root / name) == expected, name
    return metadata


def write_archive(fileobj, source: Path, entries: list[dict]) -> None:
    with gzip.GzipFile(fileobj=fileobj, mode='wb', filename='', compresslevel=9, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
            for entry in sorted(entries, key=lambda row: row['path']):
                info = tarfile.TarInfo(entry['path'])
                info.size = entry['size']
                info.mode = 0o644
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = ''
                info.type = tarfile.REGTYPE
                info.pax_headers = {}
                with (source / entry['path']).open('rb') as content:
                    archive.addfile(info, content)


def manifest_text(entries: list[dict]) -> str:
    return ''.join(row['sha256'] + '  ' + row['path'] + '\n' for row in sorted(entries, key=lambda row: row['path']))


def check_bundle_checksums() -> bool:
    checksum_file = BUNDLE / 'SHA256SUMS'
    if not checksum_file.exists():
        return False
    for line in checksum_file.read_text().splitlines():
        expected, name = line.split('  ', 1)
        assert sha(BUNDLE / name) == expected, name
    return True


def verify(source: Path | None, deterministic: bool) -> dict:
    inventory = load(BUNDLE / 'SOURCE_CONTENTS.json')
    package = load(BUNDLE / 'PACKAGING.json')
    source_entries = inventory['entries']
    direct_count = 0
    direct_bytes = 0
    for entry in source_entries:
        if entry['storage'] != 'direct':
            continue
        path = BUNDLE / entry['path']
        assert path.is_file() and not path.is_symlink()
        assert path.stat().st_size == entry['size']
        assert sha(path) == entry['sha256'], entry['path']
        if source is not None:
            assert path.read_bytes() == (source / entry['path']).read_bytes(), entry['path']
        direct_count += 1
        direct_bytes += entry['size']
    archive_results = {}
    for label, metadata in package['archives'].items():
        entries = [row for row in source_entries if row['storage'] == label]
        expected = {row['path']: row for row in entries}
        path = BUNDLE / metadata['path']
        assert sha(path) == metadata['sha256']
        assert path.stat().st_size == metadata['size']
        with path.open('rb') as header_stream:
            header = header_stream.read(10)
        assert header[:2] == b'\x1f\x8b' and header[4:8] == b'\0\0\0\0'
        assert not (header[3] & 8), 'gzip filename metadata must be absent'
        seen = []
        raw_bytes = 0
        with tarfile.open(path, 'r:gz') as archive:
            for member in archive:
                assert member.name in expected, member.name
                assert member.isreg() and member.mode == 0o644
                assert member.uid == member.gid == 0 and member.uname == member.gname == ''
                assert member.mtime == 0 and not member.pax_headers
                stream = archive.extractfile(member)
                assert stream is not None
                data = stream.read()
                row = expected[member.name]
                assert len(data) == row['size'] == member.size
                assert hashlib.sha256(data).hexdigest() == row['sha256'], member.name
                if source is not None:
                    assert data == (source / member.name).read_bytes(), member.name
                seen.append(member.name)
                raw_bytes += len(data)
        assert seen == sorted(expected) and len(seen) == len(set(seen))
        assert (BUNDLE / metadata['contents_manifest']).read_text() == manifest_text(entries)
        reproduced = None
        if deterministic:
            assert source is not None, '--check-determinism requires --source'
            memory = io.BytesIO()
            write_archive(memory, source, entries)
            reproduced = hashlib.sha256(memory.getvalue()).hexdigest()
            assert reproduced == metadata['sha256']
        archive_results[label] = {
            'members': len(seen), 'uncompressed_member_bytes': raw_bytes,
            'archive_bytes': metadata['size'], 'sha256': metadata['sha256'],
            'gzip_mtime_zero': True, 'gzip_filename_absent': True,
            'tar_metadata_normalized': True, 'all_member_hashes_match': True,
            'all_member_bytes_match_source': source is not None,
            'deterministic_rebuild_sha256': reproduced,
        }
    freezes = {label: verify_freeze(BUNDLE / prefix) for label, prefix in (('v1', ''), ('v2', 'v2'))}
    if source is not None:
        assert freezes['v1'] == verify_freeze(source)
        assert freezes['v2'] == verify_freeze(source / 'v2')
        for prefix in ('', 'v2'):
            original = load(source / prefix / 'results/completion-verification.json')
            for name, expected_hash in original['result_hashes'].items():
                assert sha(source / prefix / 'results' / name) == expected_hash
                assert sha(BUNDLE / prefix / 'results' / name) == expected_hash
    candidates = {}
    for label, prefix in (('v1', ''), ('v2', 'v2')):
        declared = load(BUNDLE / prefix / 'results/candidate-artifacts.json')
        candidates[label] = {}
        for candidate in ('X', 'Y'):
            actual_hash = sha(BUNDLE / prefix / 'artifacts' / (candidate + '.py'))
            assert actual_hash == declared[candidate]['sha256']
            candidates[label][candidate] = actual_hash
    assert candidates['v1'] == candidates['v2']
    check_bundle_checksums()
    return {
        'verified': True, 'original_source_compared': source is not None,
        'direct_original_files': direct_count, 'direct_original_bytes': direct_bytes,
        'direct_original_bytes_match': source is not None,
        'archive_original_members': sum(row['members'] for row in archive_results.values()),
        'archives': archive_results, 'freezes': freezes, 'candidate_sha256': candidates,
        'source_result_hashes_unchanged': source is not None,
        'candidate_source_text_inspected': False, 'scoring_or_model_evaluation_executed_during_packaging': False,
    }


def build(source: Path) -> dict:
    assert source.is_dir() and source != BUNDLE
    assert not (BUNDLE / 'SOURCE_CONTENTS.json').exists(), 'Bundle already exists; use verify'
    before = {'v1': verify_freeze(source), 'v2': verify_freeze(source / 'v2')}
    chosen: dict[str, str] = {}
    excluded = []
    def include(path: Path, storage: str):
        assert stat.S_ISREG(path.lstat().st_mode), str(path)
        name = path.relative_to(source).as_posix()
        assert name not in chosen and '\n' not in name
        chosen[name] = storage
    def include_tree(path: Path, storage: str):
        for item in files_under(path):
            include(item, storage)
    def exclude(path: Path, reason: str):
        entries = list(files_under(path))
        excluded.append({'path': path.relative_to(source).as_posix(), 'reason': reason,
                         'non_directory_entries': len(entries),
                         'regular_file_bytes': sum(p.lstat().st_size for p in entries if stat.S_ISREG(p.lstat().st_mode))})
    for label, prefix in (('v1', ''), ('v2', 'v2')):
        base = source / prefix
        include_tree(base / 'frozen', 'direct')
        include_tree(base / 'artifacts', 'direct')
        for name in ('FREEZE.json', 'FROZEN.sha256'):
            include(base / name, 'direct')
        exclude(base / 'preparation-selftest', 'Regenerable preparation self-test fixture workspaces; frozen selftest.json is preserved')
        result_dir = base / 'results'
        trials = []
        for path in sorted(result_dir.iterdir()):
            if path.is_dir():
                trials.append(path)
            else:
                include(path, 'direct')
        assert len(trials) == 96
        for trial in trials:
            for path in sorted(trial.iterdir()):
                if path.name == 'repo' and path.is_dir():
                    exclude(path, 'Regenerable trial Git working tree and .git; complete before/after audit snapshots are archived')
                elif path.is_dir():
                    items = list(files_under(path))
                    if items:
                        for item in items:
                            include(item, label)
                    else:
                        exclude(path, 'Empty trial HOME/XDG/TMP directory; no file content omitted')
                else:
                    include(path, label)
    include(source / 'v2/pre-execution-verification.json', 'direct')
    include_tree(source / 'v2/help-evidence', 'direct')
    for label in ('X', 'Y'):
        for name in ('home', 'xdg', 'tmp'):
            path = source / 'v2/help-evidence' / label / name
            assert not list(files_under(path))
            exclude(path, 'Empty CLI-help HOME/XDG/TMP directory; stdout/stderr and verification are preserved')
    exclude(source / 'v2/invariance-fixtures', 'Regenerable v1/v2 fixture comparison workspaces; AST/operation invariance proofs are preserved')
    all_source_entries = list(files_under(source))
    excluded_prefixes = [row['path'] + '/' for row in excluded]
    uncovered = [path.relative_to(source).as_posix() for path in all_source_entries
                 if path.relative_to(source).as_posix() not in chosen and
                 not any(path.relative_to(source).as_posix().startswith(prefix) for prefix in excluded_prefixes)]
    assert not uncovered, uncovered
    entries = []
    for name, storage in sorted(chosen.items()):
        path = source / name
        entries.append({'path': name, 'storage': storage, 'size': path.stat().st_size,
                        'sha256': sha(path), 'source_mode': stat.S_IMODE(path.stat().st_mode)})
        if storage == 'direct':
            target = BUNDLE / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            target.chmod(stat.S_IMODE(path.stat().st_mode))
    (BUNDLE / 'archives').mkdir()
    archives = {}
    for label in ('v1', 'v2'):
        members = [row for row in entries if row['storage'] == label]
        name = 'archives/' + label + '-trials.tar.gz'
        target = BUNDLE / name
        with target.open('wb') as stream:
            write_archive(stream, source, members)
        contents = 'archives/' + label + '-trials.contents.sha256'
        (BUNDLE / contents).write_text(manifest_text(members))
        archives[label] = {'path': name, 'size': target.stat().st_size, 'sha256': sha(target),
                           'members': len(members), 'uncompressed_member_bytes': sum(row['size'] for row in members),
                           'contents_manifest': contents}
    save(BUNDLE / 'SOURCE_CONTENTS.json', {'source_root': str(source), 'entries': entries})
    save(BUNDLE / 'EXCLUDED_SOURCE_PATHS.json', {
        'source_root': str(source), 'excluded_directories': excluded,
        'all_source_non_directory_entries': len(all_source_entries),
        'included_original_regular_files': len(entries),
        'excluded_source_non_directory_entries': len(all_source_entries) - len(entries),
        'unaccounted_original_entries': [],
    })
    package = {'format_version': 1, 'source_root': str(source), 'archives': archives,
               'direct_original_files': sum(row['storage'] == 'direct' for row in entries),
               'direct_original_bytes': sum(row['size'] for row in entries if row['storage'] == 'direct'),
               'archive_compression': {'gzip_mtime': 0, 'gzip_filename': '', 'level': 9,
                                       'tar_format': 'PAX_FORMAT', 'uid': 0, 'gid': 0,
                                       'uname': '', 'gname': '', 'mtime': 0, 'mode': '0644',
                                       'member_order': 'lexicographic root-relative path'},
               'python_version': sys.version, 'zlib_version': zlib.ZLIB_RUNTIME_VERSION,
               'original_freezes': before, 'candidate_or_grading_files_modified': False,
               'v2_is_post_disclosure_evaluator_correction': True, 'v2_is_new_unseen_set': False}
    save(BUNDLE / 'PACKAGING.json', package)
    readme = f'''# diffscope CLI契約評価2 — Git保存用証拠

確定済みのv1・v2の評価資産と全試行証拠を保存した。凍結コード、採点条件、候補成果物、原記録の内容は変更していない。v1の原成績はX=14/16・Y=11/16、既存APIの反復 `--path` 形式に評価器だけを修正したv2はX=16/16・Y=12/16で、それぞれ3反復とも同じ成績だった。

v2はv1の内容開示後の評価器修正再実行であり、新しい未知タスク集合ではない。保存作業では候補の採点やモデル評価を実行していない。この証拠は共有OS上のCLI成果物評価であり、LLM自体の比較や完全な隔離実行を意味しない。

## 保存した内容

- `frozen/`、`FREEZE.json`、`FROZEN.sha256`、`artifacts/`、`results/` がv1。`v2/` 配下に同じ構成のv2を保持した。
- 固定したタスク・期待値・自己テスト・順序・採点器、公開契約のpreparation_corrections、v2の修正diff・AST/全操作比較・実行前後の固定検証を直接保存した。
- `v2/help-evidence/` に両候補の公開 `scope --help` のstdout/stderrと確認結果を保存した。
- `results/` と `v2/results/` の直下には、全件を集約したrecords、progress記録、summary、report、完了検証、追加分析を原本のまま置いた。
- 各試行のrecord、operation、scopeの実際のJSON、前後の全監査snapshot、外部ヘルパー検出マーカーと検出用helperをアーカイブに保存した。v1・v2は各96試行・210操作である。
- 原本由来の直接保存ファイルは{package['direct_original_files']}件。アーカイブはv1が{archives['v1']['members']}件、v2が{archives['v2']['members']}件、合計{sum(item['members'] for item in archives.values())}件である。

## アーカイブと内容ハッシュ

| アーカイブ | メンバー数 | 展開後のファイルbytes合計 | 圧縮bytes | SHA-256 |
|---|---:|---:|---:|---|
| `archives/v1-trials.tar.gz` | {archives['v1']['members']} | {archives['v1']['uncompressed_member_bytes']} | {archives['v1']['size']} | `{archives['v1']['sha256']}` |
| `archives/v2-trials.tar.gz` | {archives['v2']['members']} | {archives['v2']['uncompressed_member_bytes']} | {archives['v2']['size']} | `{archives['v2']['sha256']}` |

gzipのmtimeは0、filenameヘッダーは空。tarの全メンバーはpath順、uid/gid/mtime=0、uname/gname空、mode=0644に正規化した。アーカイブを2回生成して圧縮ファイルSHA-256が一致することを確認し、全メンバーbytesを原本と直接比較した。アーカイブ内のメタデータ正規化は、証拠JSON内に記録済みの元リポジトリmode・mtime・ハッシュ等を変更しない。

`archives/*.contents.sha256` は各アーカイブ全メンバーの内容SHA-256一覧。`SOURCE_CONTENTS.json` は全保存原本の元相対path、サイズ、内容ハッシュ、直接保存/アーカイブへの対応を記録する。`SHA256SUMS` は保存先の成果物一式のハッシュ一覧。`VERIFICATION.json` は原本bytes比較・候補同一性・新旧freeze・再生成一致の検証結果である。

## 除外した原本

原本ルートは `{source}`。以下のみを除外し、全原本エントリが保存または明示除外のいずれかであることを確認した。正確な各ディレクトリ名・理由・項目数・bytesは `EXCLUDED_SOURCE_PATHS.json` に記録した。

| 除外した元の相対path | 理由 |
|---|---|
| `preparation-selftest/` | 再生成可能なv1準備fixture。凍結された自己テスト結果と期待値は保存済み |
| `v2/preparation-selftest/` | 再生成可能なv2準備fixture。凍結された自己テスト結果と期待値は保存済み |
| `v2/invariance-fixtures/` | v1/v2比較用の再生成可能fixture。AST・操作比較・期待値一致の証明は保存済み |
| `results/<96試行名>/repo/` | 再生成可能なGit作業領域と.git。実行前後の全監査snapshotはアーカイブに保存 |
| `v2/results/<96試行名>/repo/` | 同上 |
| `results/<試行名>/home/`, `xdg/`, `tmp/` およびv2の同じpath | 空であることを確認した環境ディレクトリ。ファイル内容の省略はない |
| `v2/help-evidence/{{X,Y}}/{{home,xdg,tmp}}/` | 空のヘルプ実行環境。stdout/stderr/確認記録は保存 |

fixture本体のGitオブジェクトや作業ファイルは保存していない。凍結されたfixture生成器が再実行時に新規生成する。原実行時のmtime等は監査snapshotに残っている。原本ファイルを削除・更新していない。

## 保存内容の検証

このディレクトリから実行する。候補コードの内容を表示せず、ハッシュと保存証拠を検証する。`frozen/benchmark.py verify` は「保存された435自己試験結果を含む凍結資産のハッシュ検査」であり、自己試験自体の再実行ではない。`evidence_bundle.py verify` も保存内容を検証し、採点・自己試験・モデル評価を実行しない。

```bash
python3 -B evidence_bundle.py verify
python3 -B frozen/benchmark.py verify
python3 -B v2/frozen/benchmark.py verify
```

原本が利用できる環境では、全bytes比較とアーカイブ再生成一致も再確認できる。

```bash
python3 -B evidence_bundle.py verify --source {source} --check-determinism
```

## 証拠の展開と再実行時のレイアウト

アーカイブメンバーは保存先ルートからの相対pathであり、展開すると `results/<試行名>/...` と `v2/results/<試行名>/...` に戻る。概要ファイルとは重複しない。展開しなくても集約recordsから全操作を読める。

```bash
tar -xzf archives/v1-trials.tar.gz -C .
tar -xzf archives/v2-trials.tar.gz -C .
```

再採点は専用scratchコピーで行う。凍結runnerは自身の配置からROOTを解決し、candidateと新しいresults名をそのROOT内に要求する。v1とv2のそれぞれに `frozen/`、`FREEZE.json`、`FROZEN.sha256`、`artifacts/X.py`、`artifacts/Y.py` をコピーする。

```bash
saved_evaluation_root="$(pwd)"
reproduction_root="$(mktemp -d /workspace/scratch/17834794a54a/contract-validation2-repro.XXXXXX)"
mkdir -p "$reproduction_root/v1/artifacts" "$reproduction_root/v2/artifacts"
cp -R "$saved_evaluation_root/frozen" "$reproduction_root/v1/frozen"
cp "$saved_evaluation_root/FREEZE.json" "$saved_evaluation_root/FROZEN.sha256" "$reproduction_root/v1/"
cp "$saved_evaluation_root/artifacts/X.py" "$saved_evaluation_root/artifacts/Y.py" "$reproduction_root/v1/artifacts/"
cp -R "$saved_evaluation_root/v2/frozen" "$reproduction_root/v2/frozen"
cp "$saved_evaluation_root/v2/FREEZE.json" "$saved_evaluation_root/v2/FROZEN.sha256" "$reproduction_root/v2/"
cp "$saved_evaluation_root/v2/artifacts/X.py" "$saved_evaluation_root/v2/artifacts/Y.py" "$reproduction_root/v2/artifacts/"
python3 -B "$reproduction_root/v1/frozen/benchmark.py" verify
python3 -B "$reproduction_root/v2/frozen/benchmark.py" verify
python3 -B "$reproduction_root/v1/frozen/benchmark.py" execute --candidate X="$reproduction_root/v1/artifacts/X.py" --candidate Y="$reproduction_root/v1/artifacts/Y.py" --results results-rerun-1
python3 -B "$reproduction_root/v2/frozen/benchmark.py" execute --candidate X="$reproduction_root/v2/artifacts/X.py" --candidate Y="$reproduction_root/v2/artifacts/Y.py" --results results-rerun-1
```

新しい結果はscratchの `v1/results-rerun-1/` と `v2/results-rerun-1/` に作られ、試行Git作業領域も新規生成される。原記録や凍結READMEに含まれる旧絶対pathは証拠の一部として変更していないため、再実行にはこのscratch配置例を使う。

## 自己試験そのものの再実行

自己試験を再実行する場合は、さらに別の新規scratchへ生成入力4ファイルをコピーし、`prepare` を実行する。以下はv2の例である。v1では `selftest_source_root` を保存先ルートにする。

```bash
selftest_source_root="$(pwd)/v2"
selftest_root="$(mktemp -d /workspace/scratch/17834794a54a/contract-validation2-selftest.XXXXXX)"
mkdir -p "$selftest_root/frozen"
cp "$selftest_source_root/frozen/benchmark.py" "$selftest_source_root/frozen/fixtures.py" "$selftest_source_root/frozen/contract.json" "$selftest_source_root/frozen/README.md" "$selftest_root/frozen/"
python3 -B "$selftest_root/frozen/benchmark.py" prepare
```

この `prepare` は435件の正例・誤例自己試験を実際に実行し、新しいscratch内へfixture、自己試験結果、実行順、準備用の凍結情報を生成する。候補の採点は行わない。原frozenと保存済み自己試験結果は変更しない。

Git commit/pushはこの保存処理に含めていない。
'''
    (BUNDLE / 'README.md').write_text(readme)
    report = verify(source, deterministic=True)
    save(BUNDLE / 'VERIFICATION.json', report)
    all_files = sorted(path for path in files_under(BUNDLE) if path.name != 'SHA256SUMS')
    (BUNDLE / 'SHA256SUMS').write_text(''.join(sha(path) + '  ' + path.relative_to(BUNDLE).as_posix() + '\n' for path in all_files))
    assert check_bundle_checksums()
    assert before['v1'] == verify_freeze(source) and before['v2'] == verify_freeze(source / 'v2')
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('build', 'verify'))
    parser.add_argument('--source', type=Path)
    parser.add_argument('--check-determinism', action='store_true')
    args = parser.parse_args()
    source = args.source.resolve() if args.source else None
    if args.command == 'build':
        assert source is not None
        result = build(source)
    else:
        result = verify(source, args.check_determinism)
    print(json.dumps({'verification': result, 'bundle_sha256_manifest_verified': check_bundle_checksums(),
                      'bundle_root': str(BUNDLE)}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
