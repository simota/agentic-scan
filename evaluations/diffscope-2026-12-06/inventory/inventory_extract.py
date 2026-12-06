#!/usr/bin/env python3
"""Inventory the fixed baseline's Git blobs into a new directory outside the clone."""
import argparse
import ast
import collections
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

BASELINE = 'e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repo', type=Path, required=True, help='clone containing the fixed baseline commit')
parser.add_argument('--out', type=Path, required=True, help='new output directory outside the clone')
args = parser.parse_args()
ROOT = args.repo.resolve()
env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
           GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1')

def git_command(*arguments):
    return ['git', '--no-pager', '-C', str(ROOT), '-c', 'core.fsmonitor=false', *arguments]

def git_output(*arguments):
    return subprocess.check_output(git_command(*arguments), env=env)

ROOT = Path(os.fsdecode(git_output('rev-parse', '--show-toplevel').rstrip(b'\n'))).resolve()
if git_output('rev-parse', '--verify', BASELINE + '^{commit}').decode().strip() != BASELINE:
    parser.error('the fixed baseline commit is unavailable in --repo')
git_dir = Path(os.fsdecode(git_output('rev-parse', '--absolute-git-dir').rstrip(b'\n'))).resolve()
common_dir = Path(os.fsdecode(git_output('rev-parse', '--git-common-dir').rstrip(b'\n')))
common_dir = (ROOT / common_dir).resolve()
OUT = args.out.resolve()
if any(OUT == protected or protected in OUT.parents for protected in (ROOT, git_dir, common_dir)):
    parser.error('--out must be outside the clone and its Git metadata')
OUT.mkdir(parents=True, exist_ok=False)
tracked = git_output('ls-tree', '-r', '--name-only', '-z', BASELINE).decode().split('\0')
tracked = [p for p in tracked if p]
head = BASELINE
observed_head = git_output('rev-parse', 'HEAD').decode().strip()
# Do not refresh or traverse the working tree just to record its status.
status = None
names = sorted({p.split('/')[0] for p in tracked if p.endswith('/SKILL.md') and p == f'{p.split("/")[0]}/skills/{p.split("/")[0]}/SKILL.md' and f'{p.split("/")[0]}/Makefile' in tracked})
batch = subprocess.Popen(git_command('cat-file', '--batch'), env=env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
blob_cache = {}

def source_bytes(rel):
    if rel not in blob_cache:
        batch.stdin.write((BASELINE+':'+rel+'\n').encode())
        batch.stdin.flush()
        header = batch.stdout.readline().split()
        if len(header) != 3 or header[1] != b'blob':
            raise ValueError(f'Cannot read baseline blob: {rel}: {header}')
        blob_cache[rel] = batch.stdout.read(int(header[2]))
        batch.stdout.read(1)
    return blob_cache[rel]

def source_text(rel):
    return source_bytes(rel).decode('utf-8')

all_records = []
skills = []
duplicate_groups = collections.defaultdict(list)
stdlib = set(sys.stdlib_module_names)

def file_record(rel):
    b = source_bytes(rel)
    s = b.decode('utf-8', errors='replace')
    return {'path': rel, 'bytes': len(b), 'chars': len(s), 'lines': len(s.splitlines()), 'words_whitespace': len(s.split()), 'sha256': hashlib.sha256(b).hexdigest()}

def fm(s):
    result = {}
    lines = s.split('---', 2)[1].strip().splitlines() if s.startswith('---\n') else []
    for line in lines:
        if ':' in line:
            key, value = line.split(':', 1)
            result[key] = value.strip().strip('"')
    return result

def sections(s):
    result = {}
    title = 'frontmatter'
    start = 1
    lines = []
    for n, line in enumerate(s.splitlines(), 1):
        if line.startswith('## '):
            result[title] = {'start_line': start, 'end_line': n-1, 'text': '\n'.join(lines)}
            title, start, lines = line[3:], n, [line]
        else:
            lines.append(line)
    result[title] = {'start_line': start, 'end_line': n, 'text': '\n'.join(lines)}
    return result

def scripts_metadata(p, local_names):
    s = source_text(str(p.relative_to(ROOT)))
    result = {'path': str(p.relative_to(ROOT)), 'cli_main': False, 'imports_stdlib': [], 'imports_local': [], 'imports_other': [], 'subcommands': [], 'arguments': []}
    try:
        tree = ast.parse(s)
    except SyntaxError as exc:
        result['parse_error'] = str(exc)
        return result
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(a.name.split('.')[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split('.')[0])
        elif isinstance(node, ast.If) and re.search(r"__name__\s*==\s*['\"]__main__['\"]", ast.get_source_segment(s, node.test) or ''):
            result['cli_main'] = True
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == 'add_parser' and node.args and isinstance(node.args[0], ast.Constant):
                result['subcommands'].append(node.args[0].value)
            if node.func.attr == 'add_argument':
                result['arguments'].append([a.value for a in node.args if isinstance(a, ast.Constant)])
    for imp in sorted(imports):
        dest = 'imports_local' if imp in local_names else 'imports_stdlib' if imp in stdlib or imp == '__future__' else 'imports_other'
        result[dest].append(imp)
    result['docstring'] = (ast.get_docstring(tree) or '')
    result['subprocess_lines'] = [{'line': n, 'text': line.strip()} for n, line in enumerate(s.splitlines(), 1) if re.search(r'(subprocess\.|shutil.which|Popen|CHROME|WEASYPRINT|PLAYWRIGHT)', line)]
    return result

for name in names:
    base = ROOT/name
    install_root = f'{name}/skills/{name}'
    all_in_subtree = [p for p in tracked if p.startswith(name+'/')]
    payload_files = [p for p in all_in_subtree if p.startswith(install_root+'/')]
    records = [file_record(p) for p in payload_files]
    for r in records:
        r['skill'] = name
        r['relative_path'] = str(Path(r['path']).relative_to(install_root))
        part = Path(r['relative_path']).parts[0]
        r['category'] = 'skill' if part == 'SKILL.md' else 'assets' if {'report_assets','assets'}.intersection(Path(r['relative_path']).parts) else part
        duplicate_groups[r['sha256']].append(r['path'])
    all_records += records
    s = source_text(install_root+'/SKILL.md')
    secs = sections(s)
    refs = []
    for ref_path in sorted(p for p in payload_files if p.startswith(install_root+'/reference/')):
        p = ROOT/ref_path
        ref_text = source_text(ref_path)
        lines = ref_text.splitlines()
        rel = str(p.relative_to(base/'skills'/name))
        read_when = re.search(r'(?m)^\*\*Read when:\*\*[^\n]*(?:\n(?!\s*$)[^\n]*)*',ref_text)
        refs.append({'path': str(p.relative_to(ROOT)), 'read_when': read_when.group(0) if read_when else None, 'headings': [x for x in lines if x.startswith('#')], 'cited_in_skill': rel in s})
    pyfiles = [ROOT/p for p in sorted(payload_files) if p.startswith(install_root+'/scripts/') and p.endswith('.py')]
    local_names = {p.stem for p in pyfiles} | {p.parent.name for p in pyfiles if p.parent.name != 'scripts'}
    scripts = [scripts_metadata(p, local_names) for p in pyfiles]
    by_cat = {}
    for cat in sorted({r['category'] for r in records}):
        rows = [r for r in records if r['category'] == cat]
        by_cat[cat] = {'files': len(rows), 'bytes': sum(r['bytes'] for r in rows), 'chars': sum(r['chars'] for r in rows), 'words_whitespace': sum(r['words_whitespace'] for r in rows)}
    test_files = [p for p in all_in_subtree if '/tests/' in p and Path(p).name.startswith('test_') and p.endswith('.py')]
    test_definitions = 0
    for p in test_files:
        try:
            tree = ast.parse(source_text(p))
            test_definitions += sum(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith('test_') for n in ast.walk(tree))
        except SyntaxError:
            pass
    make = source_text(name+'/Makefile')
    readme = source_text(name+'/README.md')
    skills.append({
        'name': name, 'source_root': name, 'installable_root': install_root, 'entrypoint': install_root+'/SKILL.md',
        'frontmatter': fm(s), 'skill_sections': secs, 'readme': readme,
        'payload': {'files': len(records), 'bytes': sum(r['bytes'] for r in records), 'by_category': by_cat},
        'references': refs, 'templates': [r for r in records if r['category']=='templates'], 'scripts': scripts,
        'tests': {'files': len(test_files), 'test_definitions_ast': test_definitions, 'paths': test_files},
        'makefile': make, 'make_targets': [{'line': n, 'text': l} for n,l in enumerate(make.splitlines(),1) if re.match(r'^[\w-]+\s*:', l)],
        'local_ci_files': [p for p in all_in_subtree if '/.github/workflows/' in p],
        'referenced_other_skill_names': sorted({n for n in names if n != name and n in s}),
        'all_subtree_files': len(all_in_subtree),
    })

dups = [{'sha256': sha, 'copies': len(paths), 'bytes_each': len(source_bytes(paths[0])), 'paths': paths} for sha,paths in duplicate_groups.items() if len(paths)>1]
dups.sort(key=lambda d:(-d['bytes_each']*(d['copies']-1),d['paths'][0]))
all_same_basename = collections.defaultdict(list)
for r in all_records:
    all_same_basename[r['relative_path']].append(r)
same_path_groups = [{'relative_path': p, 'copies': len(rs), 'distinct_hashes': len({r['sha256'] for r in rs}), 'total_bytes': sum(r['bytes'] for r in rs), 'paths':[r['path'] for r in rs]} for p,rs in all_same_basename.items() if len(rs)>1]
same_path_groups.sort(key=lambda d:(-d['copies'],d['relative_path']))
result = {
    'repository': str(ROOT), 'head': head, 'working_tree_head_at_measurement': observed_head, 'git_status_at_measurement': status, 'python': sys.version,
    'token_measurement': {'available': False, 'reason': 'Not measured by this reproducer. Tokenizer availability is not probed and no dependencies are installed. words_whitespace and chars are sizes, not model tokens.'},
    'reproduction': {'baseline': BASELINE, 'working_tree_status': 'not inspected',
                     'source': 'Git objects only; working files and checkout state are not inputs'},
    'measurement_scope': 'Pinned baseline Git blobs inside each <name>/skills/<name> payload, read through git cat-file; no working-tree edits or symlink dereference outside source.',
    'skills': skills, 'files': all_records, 'exact_duplicate_groups': dups, 'same_relative_path_groups': same_path_groups,
    'all_tracked_workflows': [p for p in tracked if '/.github/workflows/' in p or p.startswith('.github/workflows/')],
}
(OUT/'inventory.raw.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n', encoding='utf-8')
(OUT/'files.tsv').write_text('path\tcategory\tbytes\tchars\tlines\tsha256\n'+''.join('\t'.join(str(r[k]) for k in ['path','category','bytes','chars','lines','sha256'])+'\n' for r in all_records), encoding='utf-8')
summary = {
    'head':head, 'git_status':status, 'skill_count':len(skills), 'payload_files':len(all_records), 'payload_bytes':sum(r['bytes'] for r in all_records),
    'exact_duplicate_groups':len(dups), 'exact_duplicate_extra_bytes':sum(d['bytes_each']*(d['copies']-1) for d in dups),
    'skills':[{'name':x['name'],'skill_bytes':x['payload']['by_category']['skill']['bytes'],'references':len(x['references']),'reference_bytes':x['payload']['by_category'].get('reference',{}).get('bytes',0),'scripts':len(x['scripts']),'payload_files':x['payload']['files'],'payload_bytes':x['payload']['bytes'],'tests':x['tests']['files'],'test_definitions_ast':x['tests']['test_definitions_ast'],'unknown_imports':sorted({s for p in x['scripts'] for s in p['imports_other']})} for x in skills]
}
(OUT/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n', encoding='utf-8')
batch.stdin.close()
batch.wait()
print(json.dumps(summary,ensure_ascii=False,indent=2))
