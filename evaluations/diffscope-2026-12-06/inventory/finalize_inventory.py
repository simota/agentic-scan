#!/usr/bin/env python3
"""Render an extracted baseline inventory with the original audit's fixed annotations."""
import argparse
import json
import os
import subprocess
from pathlib import Path

BASELINE = 'e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repo', type=Path, required=True, help='clone containing the fixed baseline commit')
parser.add_argument('--out', type=Path, required=True, help='directory created by inventory_extract.py')
args = parser.parse_args()
ROOT = args.repo.resolve()
env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
           GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1')

def git_output(*arguments):
    return subprocess.check_output(['git', '--no-pager', '-C', str(ROOT),
                                    '-c', 'core.fsmonitor=false', *arguments], env=env)

ROOT = Path(os.fsdecode(git_output('rev-parse', '--show-toplevel').rstrip(b'\n'))).resolve()
if git_output('rev-parse', '--verify', BASELINE + '^{commit}').decode().strip() != BASELINE:
    parser.error('the fixed baseline commit is unavailable in --repo')
git_dir = Path(os.fsdecode(git_output('rev-parse', '--absolute-git-dir').rstrip(b'\n'))).resolve()
common_dir = (ROOT / os.fsdecode(git_output('rev-parse', '--git-common-dir').rstrip(b'\n'))).resolve()
OUT = args.out.resolve()
if any(OUT == protected or protected in OUT.parents for protected in (ROOT, git_dir, common_dir)):
    parser.error('--out must be outside the clone and its Git metadata')
for name in ('inventory.json', 'inventory.md'):
    if (OUT / name).exists() or (OUT / name).is_symlink():
        parser.error(f'refusing to overwrite {OUT / name}; use a fresh output directory')
raw_path = OUT / 'inventory.raw.json'
if raw_path.is_symlink():
    parser.error('inventory.raw.json must be a regular file, not a symlink')
raw = json.loads(raw_path.read_text(encoding='utf-8'))
if raw['head'] != BASELINE:
    parser.error('inventory.raw.json does not describe the fixed baseline')
source_extraction_repository = raw['repository']
raw['repository'] = str(ROOT)
last_status = None
file_by_path = {r['path']:r for r in raw['files']}

profiles = {
 'architecture-scan': {
  'purpose_ja': 'モジュール・依存関係・データ所有権・変更ホットスポットを地図化し、境界、結合、規約、障害処理、契約、運用性をレビューする。設計・信頼性監査が適用条件。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → REPORT',
  'main_tools': 'depgraph.py → findings.py merge/renumber → render.py → findings.py check --repo',
  'outputs': ['findings.json','dashboard.html','report.md'],
  'python_minimum': 'README: 3.9+',
  'optional_dependencies': ['tests: pandoc','tests: Node.js','tests: Playwright/Chromium'],
  'handoffs': ['logic-scan: 計算上の誤結果','data-integrity-scan: 制約・migration・lost update','security-scan: 認可・tenancyの穴','test-gap-scan: 未検証の振舞い','prune-scan: 削除・縮小','performance-scan: 遅い処理'],
  'check_smoke': '全sampleをja/enでrender、meta.langで再render、findings check、triage、drafts、compare、SARIF、carryまで。',
  'contract_gate': 'findings.py check',
 },
 'bug-scan': {
  'purpose_ja': 'Gitの修正履歴から不具合混入経路・繰返しパターン・欠陥台帳を作る。単一の稼働中バグを修正する用途は対象外。',
  'workflow': 'RECON → CATALOG → HISTORY → TRIAGE → REVIEW → VERIFY → RECONCILE → REPORT',
  'main_tools': 'surfaces.py / history.py → findings.py merge/renumber → render.py → contract_check.py --repo; ledger.pyで任意の継続台帳',
  'outputs': ['findings.json','surfaces.json','history.json','dashboard.html','report.html','report.pdf'],
  'python_minimum': 'README: 3.9+',
  'optional_dependencies': ['PDF: Chrome/Chromium または WeasyPrint','tests: Playwright/Chromium'],
  'handoffs': ['他の*-scan: 分野別監査（他scanの結果が明示指定された場合はimport_findings.pyで取り込む）','coding-debug: 単一バグの原因特定（この12スキル外）','refactor-scan: リファクタ順序（この12スキル外）','verify-scan: 実行・再現（この12スキル外）'],
  'check_smoke': 'findings/surfaces/historyのja/en sample、順序、HTML render --no-pdf、PDF省略理由merge後のcontract、issues/SARIF/CSV、impact。',
  'contract_gate': 'contract_check.py',
 },
 'data-integrity-scan': {
  'purpose_ja': '重要テーブルと全writer・schema・migrationを追い、破損・消失・ロックを生む制約、transaction、deploy/backfill、lost updateをレビューする。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → PLAN → REPORT',
  'main_tools': 'recon.py → findings.py merge/renumber → render.py → findings.py check --repo',
  'outputs': ['findings.json','dashboard.html','report.md'],
  'python_minimum': 'README: 3.9+',
  'optional_dependencies': ['tests: Node.js / Playwright/Chromium'],
  'handoffs': ['architecture-scan: データ所有権','performance-scan: 索引・クエリ速度','privacy-scan: 個人データ・削除権','test-gap-scan: 未検証writer','prune-scan: 不要テーブル','logic-scan: コード側の丸め・暦・日時'],
  'check_smoke': '全sampleをja/enでrender、meta.langで再render、findings check。template存在とpayload内symlink禁止も検査。',
  'contract_gate': 'findings.py check',
 },
 'infra-security-scan': {
  'purpose_ja': 'Terraform/OpenTofu、plan JSON、CloudFormation、Kubernetes、AWS/GCP設定exportから露出・権限・信頼関係・攻撃経路を静的レビューする。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → REPORT',
  'main_tools': 'iac_scan.py → findings.py merge/renumber/status → render.py → contract_check.py',
  'outputs': ['findings.json','iac.json','dashboard.html','assessment.html','assessment.pdf'],
  'python_minimum': 'README: 3.10+',
  'optional_dependencies': ['PDF: Chrome/Chromium または WeasyPrint','任意のsnapshot: ユーザーが用意した設定export'],
  'handoffs': ['security-scan: アプリソース','privacy-scan: 個人情報フロー','architecture-scan: クラウド依存の故障処理','prune-scan: 未使用権限・資源'],
  'check_smoke': 'sampleをrender --no-pdf、SARIF出力、IaC fixture走査。check recipe自身はsample contract_checkを直接呼ばない。',
  'contract_gate': 'contract_check.py',
 },
 'logic-scan': {
  'purpose_ja': '重要業務フローとルール・oracleを追い、現実的な入力で誤った値を返すコードを反例付きでレビューし、修正バッチを計画する。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → PLAN → REPORT',
  'main_tools': 'recon.py → findings.py merge/renumber → render.py → findings.py check --repo',
  'outputs': ['findings.json','dashboard.html','report.md'],
  'python_minimum': 'README: 3.9+',
  'optional_dependencies': ['tests: Node.js / Playwright/Chromium','bench-score: benchmarks/score.py（配布対象外）'],
  'handoffs': ['data-integrity-scan: DB側の破損','security-scan: 権限・tenancy','architecture-scan: retry/idempotency等の故障処理','test-gap-scan: assertion不足','performance-scan: 遅い処理','prune-scan: 到達不能コード'],
  'check_smoke': '全sampleをja/enでrender、meta.langで再render、findings check。template存在とpayload内symlink禁止も検査。bench-scoreは別target。',
  'contract_gate': 'findings.py check',
 },
 'performance-scan': {
  'purpose_ja': 'ホットパスとデータ量を地図化し、N+1、無制限query、index、計算量、memory、blocking I/O、cache、pool、bundle、jobを静的レビューする。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → REPORT',
  'main_tools': 'findings.py merge → render.py → findings.py check; summary.py / compare.py / issues.py / sarif.py',
  'outputs': ['findings.json','dashboard.html','assessment.html','report.md'],
  'python_minimum': 'README: 3.9+; GNU Make 3.81+ / POSIX shell',
  'optional_dependencies': ['tests: Node.js / Playwright/Chromium','PDFはassessment.htmlを利用者が印刷'],
  'handoffs': ['architecture-scan: 構造・timeout/retry/fallback','data-integrity-scan: migration/transactionによるロック・破損','prune-scan: 不要コード・機能'],
  'check_smoke': 'sample ja/en renderとfindings check、compare/summary、issues両言語、carry→merge→set --render→check、SARIF。installer.pyもAST parse対象。',
  'contract_gate': 'findings.py check',
 },
 'privacy-scan': {
  'purpose_ja': '個人データと受領者・経路を地図化し、最小化、同意、保持・削除、本人権利、第三者提供、ログ・追跡・コピーを静的レビューする。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → REPORT',
  'main_tools': 'findings.py merge/renumber → render.py → findings.py check; findings.py diff、drafts.py、export.py',
  'outputs': ['findings.json','dashboard.html','report.md'],
  'python_minimum': 'README: 3.9+',
  'optional_dependencies': ['tests: Node.js / Playwright/Chromium'],
  'handoffs': ['security-scan: 認可回避による他人のデータ閲覧','infra-security-scan: 設定上のストレージ露出・暗号化','data-integrity-scan: schema/migration破損','prune-scan: 個人データでない不要資産'],
  'check_smoke': 'findings diff、drafts両言語、SARIF/CSV/data-map CSV、sample両言語renderとfindings check。',
  'contract_gate': 'findings.py check',
 },
 'prompt-scan': {
  'purpose_ja': 'prompt、template、tool/agent/skill定義と組立コードを棚卸し、変数、矛盾、出力契約、注入境界、切詰めの欠陥と改善案をレビューする。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → REPORT',
  'main_tools': 'inventory.py → findings.py merge → inventory.py --into → findings.py renumber → render.py → contract_check.py',
  'outputs': ['findings.json','inventory.json','dashboard.html','report.html','report.pdf'],
  'python_minimum': 'README: 3.9+',
  'optional_dependencies': ['PDF: Chrome/Chromium または WeasyPrint','モデルeval: ユーザー明示要求時だけ'],
  'handoffs': ['security-scan: ツール実行権限・secret','privacy-scan: providerへ送られる個人情報','logic-scan: model call周囲の計算','architecture-scan: API障害時の振舞い','prune-scan: 未使用prompt/agent/tool'],
  'check_smoke': 'doc refs validator、sample HTML --no-pdf、sample-app inventory、lint SARIF、High lint exit判定、compare、summary/SARIF/issues。check recipe自身はsample contract_checkを直接呼ばない。',
  'contract_gate': 'contract_check.py',
 },
 'prune-scan': {
  'purpose_ja': '目的・利用者・消費者を基準に、除去・縮小・統合可能なコード、機能、flag、依存、設定、data、asset、test、重複、API、過剰な機能をレビューする。',
  'workflow': 'RECON → UNITS → CHECKLIST → REVIEW → VERIFY → REPORT',
  'main_tools': 'inventory.py → findings.py units/merge → inventory.py --units → findings.py renumber → render.py → contract_check.py; plan.py / usage.py',
  'outputs': ['findings.json','units.json','inventory.json','dashboard.html','report.html','report.pdf'],
  'python_minimum': 'READMEはstd-libraryのみと記載。同梱旧CIの最小Pythonは3.10（最小対応版の保証とは区別）',
  'optional_dependencies': ['PDF: Chrome/Chromium または WeasyPrint','usage.py: ユーザー提供のアクセスログ'],
  'handoffs': ['performance-scan: 速度','architecture-scan: 構造・結合','security-scan: 脆弱性','削除の実装は別依頼'],
  'check_smoke': 'doc refs validator、AGENTS/CLAUDE一致、ja/en units+inventory、render --no-pdf、findings checkとrenumber。check recipe自身はsample contract_checkを直接呼ばない。',
  'contract_gate': 'contract_check.py',
 },
 'security-scan': {
  'purpose_ja': 'アプリ自身のソースでentry point、認証・認可・tenancyを地図化し、injection、upload、secret、設定、脆弱/悪意ある依存とsupply chainをレビューする。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → REPORT',
  'main_tools': 'POSIX: scan_run.py init/preflight/phase/progress/inventory/merge/capture/finish/status; 根底にdeps_scan.py、findings.py、render.py、contract_check.py',
  'outputs': ['findings.json','deps.json','evidence/','dashboard.html','assessment.html','assessment.pdf'],
  'python_minimum': 'README: 3.9+; Cargo workspace解析は3.11+; scan_run.pyはPOSIX',
  'optional_dependencies': ['PDF: Chrome/Chromium または WeasyPrint','明示的 --audit: osv-scanner / 対応ecosystem audit CLI','browser CI: hash固定requirements、Chrome、CJK fonts、poppler'],
  'handoffs': ['infra-security-scan: IAM/network/bucket/K8s設定','privacy-scan: 最小化・同意・保持・本人権利','architecture-scan: 認可が呼出し点に散る設計','prune-scan: 不要endpoint/依存'],
  'check_smoke': 'doc refs validator、sample HTML --no-pdf、offline deps_scanを自身に実行。check recipe自身はsample contract_checkを直接呼ばない。三者/専門家/evidence検証は別のopt-in profile。',
  'contract_gate': 'contract_check.py（scan_run.py finishからも呼ぶ）',
 },
 'test-gap-scan': {
  'purpose_ja': '重要フロー、流出した欠陥、テストmapを追い、欠けた経路・edge/error、弱いassertion、mock忠実性、flaky/shared state、contract、CI未実行をレビューする。',
  'workflow': 'RECON → CHECKLIST → REVIEW → VERIFY → PLAN → REPORT',
  'main_tools': 'recon.py → findings.py merge/renumber → render.py → findings.py check --repo; drafts.py / compare.py / sarif.py',
  'outputs': ['findings.json','dashboard.html','assessment.html','report.md'],
  'python_minimum': 'README: 3.9+',
  'optional_dependencies': ['tests: Node.js / Playwright/Chromium','PDFはassessment.htmlを利用者が印刷'],
  'handoffs': ['architecture-scan: testabilityを妨げる構造','prune-scan: 削除可能なtest/helper','テスト実装・特定変更の動作確認は別依頼'],
  'check_smoke': '全sampleをja/enでrender、meta.langで再render、findings check。template存在とpayload内symlink禁止も検査。',
  'contract_gate': 'findings.py check',
 },
 'ux-scan': {
  'purpose_ja': '画面、主要フロー、token、viewportを地図化し、navigation、layout、responsive、状態、form、feedback、microcopy、a11y、motion、i18n layoutをレビューする。',
  'workflow': 'RECON → FLOWS → CHECKLIST → REVIEW → VERIFY → REPORT',
  'main_tools': 'inventory.py → findings.py flows/merge → inventory.py --flows → capture.py / progress.py → findings.py renumber → render.py → contract_check.py',
  'outputs': ['findings.json','flows.json','inventory.json','dashboard.html','report.html','report.pdf','evidence.html','evidence/','mockups.html（必要時）'],
  'python_minimum': 'README: 3.10+ / GNU Make',
  'optional_dependencies': ['PDF・screenshot: Chrome/Chromium、PDF fallback WeasyPrint','UI観測: ユーザー提供URL/screenshots または明示的実行依頼'],
  'handoffs': ['performance-scan: page/bundle速度','security-scan: controlの裏の認可','logic-scan: 画面上の値の計算','privacy-scan: 同意内容と実装','prune-scan: 未到達画面/route/component','brand review: ブランド基準（この12スキル外）'],
  'check_smoke': 'doc refs validator、AGENTS/CLAUDE一致、ja/en sample準備、flowsに対するinventory、render --no-pdf、findings check、順序、progress --strict、contract --no-pdf、export3形式、同一record compare。',
  'contract_gate': 'contract_check.py',
 },
}

depth = {
 'provenance': 'Human reading notes inherited from the original fixed-baseline audit; this reproducer does not repeat that manual review.',
 'fully_read': ['root README.md / Makefile','ux-scan/AGENTS.md','prune-scan/AGENTS.md','12個のMakefile check recipe','architecture-scanのdiffscope.py','architecture-scanのtest_diffscope.py','architecture-scanのreference/diff-mode.md','performance-scan/scripts/install.py','rootおよび各スキル直下のworkflow YAML'],
 'selected_sections_read': ['全SKILL.mdのfrontmatter、見出し、phase表・REPORT入口・決定条件・Owns境界','READMEの導入、要件、実行・検証節','Makefile link/testの代表実装と全スキルtarget/変数宣言','security-scan Execution command','prompt-scan/prune-scan/ux-scanの対象・境界・run contractの選択部分','console INTEGRATION.mdのcanonical/copy指示'],
 'machine_inventoried': ['baseline payload全376ファイル: bytes/chars/lines/SHA-256','全referenceのファイル名、見出し、Read when、SKILL.mdからの直接言及','全Python moduleのAST import、literal argparse、__main__入口','全test_*.pyのAST test_*定義数','全12 diffscope.pyとtest_diffscope.pyのハッシュ'],
 'not_claimed': ['全参照資料・全script・全testの意味的精読','12スキルを実際にLLMで起動した評価','実ユーザーの個人スキルや認証の検査','実アプリへのscanner実行','脆弱性/欠陥検出精度の評価','全ファイルの共通化可能性の判定'],
 'test_execution': '元の棚卸し担当は実行していない。この再生成もテストを実行しない。root担当のmake check実測とは分け、AST定義数を実行件数として扱わない。',
}

curated = {
 'baseline': raw['head'], 'scope': raw['measurement_scope'], 'repository':raw['repository'], 'git_status_during_baseline_measurement':raw['git_status_at_measurement'], 'git_status_last_observed':last_status,
 'reproduction': {'source_extraction_repository': source_extraction_repository,
                  'working_tree_status': 'not inspected',
                  'annotations': 'fixed profiles and manual reading notes from the original baseline audit'},
 'depth': depth, 'tokens': raw['token_measurement'],
 'totals': {'skills':len(raw['skills']), 'payload_files':len(raw['files']), 'payload_bytes':sum(x['bytes'] for x in raw['files']), 'skill_bytes':sum(x['bytes'] for x in raw['files'] if x['category']=='skill'), 'reference_files':sum(x['category']=='reference' for x in raw['files']), 'reference_bytes':sum(x['bytes'] for x in raw['files'] if x['category']=='reference'), 'python_modules':sum(len(s['scripts']) for s in raw['skills']), 'test_files':sum(s['tests']['files'] for s in raw['skills']), 'test_definitions_ast':sum(s['tests']['test_definitions_ast'] for s in raw['skills']), 'exact_duplicate_groups':len(raw['exact_duplicate_groups']), 'exact_duplicate_extra_bytes':sum(d['bytes_each']*(d['copies']-1) for d in raw['exact_duplicate_groups'])},
 'skills': [], 'exact_duplicate_groups':raw['exact_duplicate_groups'], 'same_relative_path_groups':raw['same_relative_path_groups'],
 'validation_observations': [
  'root Makefileの既定はhelp。check/testは各スキルへの委譲。linkにtest/check前提はなく、privacyのみagent-known前提を持つ。',
  '全12 Makefileのcheck:testにより、test失敗時は当該checkの後続consistency/smoke recipeへ進まない。rootは他スキルを続行し最後に失敗一覧を出す。',
  '基準commitにはpayloadコピー一致gateがなく、diffscope.pyの12コピーとtest_diffscope.pyの12コピーは現在同一である。',
  'root .github/workflowsはsite公開用pages.ymlのみ。旧standaloneの5 workflowは各スキル下にあり、root workflowから呼ぶ定義はない。',
  '全116 referenceにRead whenがありSKILL.mdから直接ファイル名が言及される。これは読込条件の存在と経路の確認であり、全内容の正確性の証明ではない。',
  'testsにはskipUnless等とPlaywright/Node/PDF外部ツールへの条件がある。通常make checkの成功とbrowser/PDF経路の完全実行は同じ意味ではない。',
  '契約validatorはshape/整合性/recordの前提を検査する。reviewの完全性、所見の真偽、実環境の到達性や検出率を証明しない。',
 ],
}

for s in raw['skills']:
    name=s['name']
    p=profiles[name]
    refs=[]
    for r in s['references']:
        refs.append({**r, **{k:file_by_path[r['path']][k] for k in ['bytes','chars','lines','sha256']}, 'tokens':None})
    curated['skills'].append({
      'name':name, **p,
      'management_root': s['source_root'], 'distribution_payload':s['installable_root'], 'load_entrypoint':s['entrypoint'],
      'installation': {'entry':f'make link ONLY="{name}" または make -C {name} link','default_hosts':['~/.claude/skills','${CODEX_HOME:-~/.codex}/skills','${AGY_HOME:-~/.gemini/antigravity-cli}/skills'],'method':'payloadディレクトリ全体へのsymlink','actual_user_installation':'この担当では未確認','project_supported':'PROJECT' in s['makefile'],'custom_skills_dir_supported':'SKILLS_DIR' in s['makefile'],'claude_config_dir_supported':'CLAUDE_CONFIG_DIR' in s['makefile'],'claude_home_supported':'CLAUDE_HOME' in s['makefile'],'extra_install_helper':'performance-scan/scripts/install.py' if name=='performance-scan' else None,'test_is_link_prerequisite':False},
      'frontmatter':s['frontmatter'], 'description_chars':len(s['frontmatter']['description']),
      'payload':s['payload'], 'references':refs,'templates':s['templates'], 'scripts':s['scripts'],
      'tests':s['tests'], 'make_targets':s['make_targets'], 'local_ci_files':s['local_ci_files'],
    })
(OUT/'inventory.json').write_text(json.dumps(curated,ensure_ascii=False,indent=2)+'\n', encoding='utf-8')

def q(x):
    return '`'+str(x)+'`'

lines=[
 '# agentic-scan 12スキル棚卸し（基準commit）', '',
 f"基準: `{raw['head']}`。対象: `{raw['repository']}`。測定対象はGitに記録された各 `<name>/skills/<name>/` の配布payload。内容は固定commitのblobを `git cat-file` で読んだため、後続の作業tree変更と混ざらない。", '',
 '## 調査深度', '',
 '本文・参照・コードを全件意味的に精読した棚卸しではない。以下の手動読取記録とスキル別の注記は元の固定baseline棚卸しから継承した。今回の再生成はGit blobの機械集計と既存注記の描画を行い、手動レビューを再実施したとは扱わない。', '',
 '| 区分 | 実施内容 |', '|---|---|',
 *[f"| {label} | {'、'.join(depth[key])} |" for label,key in [('全文確認','fully_read'),('節を選んで確認','selected_sections_read'),('機械的に全件確認','machine_inventoried'),('未評価','not_claimed')]], '',
 f"テスト実行: {depth['test_execution']}", '',
 '再生成では作業treeの状態を走査せず、固定commitのGit objectだけを集計する。書込み先は指定されたclone外の出力ディレクトリのみ。当時の作業環境・状態を含む元snapshotは original-inventory-snapshot.tar.gz に保存されている。', '',
 '## 管理元・配布・読み込みの経路', '',
 'root `README.md` は12個を旧 `simota/<name>` standalone repositoryから履歴付きで取り込んだ構造と説明する。管理単位は `<name>/`、配布単位は `<name>/skills/<name>/` であり、Makefile・README・tests・examplesは配布payloadの外にある。root `Makefile:17` はMakefileと対応SKILL.mdを持つ直下directoryを列挙し、指定targetを各スキルへ送る。', '',
 '標準の `make link` はスキルpayload全体を各hostのskills directoryへsymlinkする。ホストが読む本文は `<host-skills>/<name>/SKILL.md`、そこから示される `scripts/`・`reference/`・`templates/` は同payloadの相対パスになる。ユーザー環境で実際にロードされているリンク先は本担当の検証範囲外。根拠: root `README.md` Layout/Usage、各MakefileのSKILL変数とlink recipe、各SKILLのPaths/Phases。', '',
 '| 導入先 | 既定または指定方法 |', '|---|---|',
 '| Claude | `~/.claude/skills/<name>`。architecture/data-integrity/logic/test-gapはCLAUDE_CONFIG_DIR、performanceはCLAUDE_HOMEまたはCLAUDE_CONFIG_DIRも使用 |',
 '| Codex | `${CODEX_HOME:-~/.codex}/skills/<name>` |',
 '| Antigravity | `${AGY_HOME:-~/.gemini/antigravity-cli}/skills/<name>` |',
 '| 任意skills directory | 全12スキルで `SKILLS_DIR=/path` |',
 '| project-local Claude | bug-scan以外の11スキルで `PROJECT=/path` → `<project>/.claude/skills` |',
 '| installer実装 | performanceのみ配布外の `scripts/install.py` をMakefileから使用。ほかはMakefileに実装 |', '',
 '各スキルは独立して配布できるよう、report資産やhelperをpayloadに内包している。bug-scanの `scripts/scan_report_kit/` も同梱のローカルpackageで、外部pip依存として扱わない。root `artifacts/report-style/console/INTEGRATION.md:19` はconsole.css/jsの管理元をそのartifacts配下とし、変更後に各payloadへコピーする運用を明示する。diffscope.pyには基準commitで対応する管理元・同期target・copy一致gateが見つからなかった。', '',
 '## サイズと構成', '',
 '単位はbytes。SKILLはfrontmatterを含む本文ファイル全体。Python数は同梱package内部を含む `.py` 数。testsはpayload外のtestファイル数 / ASTで数えたtest_*関数定義数で、実行件数ではない。個々のファイルのbytes/chars/lines/SHA-256は `files.tsv`、全条件・CLI/import抽出は `inventory.json` を参照。', '',
 '| スキル | SKILL bytes | 参照数 / bytes | Python数 | template数 | payload数 / bytes | testファイル / 定義数 |', '|---|---:|---:|---:|---:|---:|---:|',
]
for s in curated['skills']:
    c=s['payload']['by_category']
    lines.append(f"| {s['name']} | {c['skill']['bytes']:,} | {len(s['references'])} / {c['reference']['bytes']:,} | {len(s['scripts'])} | {len(s['templates'])} | {s['payload']['files']} / {s['payload']['bytes']:,} | {s['tests']['files']} / {s['tests']['test_definitions_ast']} |")
t=curated['totals']
lines += ['', f"合計: payload {t['payload_files']:,}ファイル / {t['payload_bytes']:,} bytes、SKILL {t['skill_bytes']:,} bytes、参照 {t['reference_files']}ファイル / {t['reference_bytes']:,} bytes、Python {t['python_modules']} modules、tests {t['test_files']}ファイル / {t['test_definitions_ast']:,}定義。", '',
 'モデルtoken数は未計測。この再生成はtokenizerの有無を調査せず、依存packageも導入しない。文字数・空白区切り語数はraw JSONに記録するが、token数として表示しない。当初の環境調査記録は元snapshotに保持される。', '',
 '全12frontmatterは `name` がdirectory名と一致し、`description` は338–396文字。`allowed-tools: Read, Grep, Glob, Bash, Write` は全12共通。description全文はJSONに記録。全116参照ファイルにRead whenがあり、対応SKILL.mdから直接言及される。', '',
 '## スキル別の入口・依存・境界', '',
]
for s in curated['skills']:
    lines += [f"### {s['name']}", '',s['purpose_ja'],'',
      f"管理・配布: {q(s['management_root'])} → {q(s['distribution_payload'])}。読み込み入口: {q(s['load_entrypoint'])}。", '',
      f"通常フロー: `{s['workflow']}`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。", '',
      f"主な補助CLIと終端検証: `{s['main_tools']}`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。", '',
      '**出力:** '+', '.join(q(x) for x in s['outputs'])+'。', '',
      '**参照資料:** '+', '.join(q(Path(x['path']).name) for x in s['references'])+'。読込条件全文はJSONのread_when。', '',
      '**テンプレート:** '+(', '.join(q(Path(x['path']).name) for x in s['templates']) if s['templates'] else '独立templates/ファイルなし（レポート形式は同梱コード/参照に実装）')+'。', '',
      '**Python modules:** '+', '.join(q(str(Path(x['path']).relative_to(s['distribution_payload']))) for x in s['scripts'])+'。', '',
      f"**依存:** {s['python_minimum']}。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。"+' '.join(s['optional_dependencies'])+'。', '',
      '**他スキルとの境界:** '+'；'.join(s['handoffs'])+'。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。', '',
      f"**make checkのsample経路:** {s['check_smoke']} 最終report契約の入口は `{s['contract_gate']}`。", '',
    ]

lines += [
 '## 重複資産', '',
 f"payload内のSHA-256完全一致は{t['exact_duplicate_groups']}グループ。各グループの1コピーを除いた重複量は{t['exact_duplicate_extra_bytes']:,} bytes（payload全体の{100*t['exact_duplicate_extra_bytes']/t['payload_bytes']:.2f}%）。この値は独立配布の価値を差し引いていないため、そのまま削除可能量を意味しない。artifacts側のcanonical consoleファイルはこのpayload集計の外。", '',
 '| 代表ファイル | コピー数 | 1コピー bytes | 該当スキル |', '|---|---:|---:|---|',
]
for d in raw['exact_duplicate_groups']:
    rep=d['paths'][0].split('/skills/',1)[1].split('/',1)[1]
    lines.append(f"| `{rep}` | {d['copies']} | {d['bytes_each']:,} | {', '.join(p.split('/')[0] for p in d['paths'])} |")
lines += ['',
 '同名でも `findings.py`、`compare.py`、`render.py` は12種すべて別ハッシュで、出力契約・ID・review ledger・validationも異なる。`reference/diff-mode.md` も12種別ハッシュで、各分野がdiffから追うものの節が固有である。これらの全意味的等価性は未評価であり、今回の棚卸しだけで統合・削除候補にはしない。', '',
 '### diffscopeの配布とテスト', '',
 '- 実装: 各 `<name>/skills/<name>/scripts/diffscope.py` の12コピーが完全一致。1コピー9,672 bytes、合計116,064 bytes。',
 '- テスト: 各 `<name>/tests/test_diffscope.py` の12コピーが完全一致。1コピー5,721 bytes。SHA-256 `1e9a4693baa98cbb355a42b5d8d15db245913af3808e8d30d3c16260135fb300`。',
 '- `scope` はgit merge-baseからbranch/head/worktree差分、ファイル状態、変更行/削除位置をJSONへ出す。`locate` はchanged/file/deleted/outsideを返す。標準ライブラリとgitを使用し、他スキルmoduleをimportしない。',
 '- 通常の `make test` はunittest discoverでこのtestを拾う。7ケースはmerge-base、default main、worktreeとuntracked、pathspec、locateとnear、usage/git error、empty diff。全12分で同じ84ケース相当。',
 '- 基準commitのtests/Makefileに、12コピーの同一性・管理元からの同期を検査するgateはない。1コピーだけ変えても、そのコピーの既存7ケースを通れば相互ドリフトを検出できない。',
 '- テストfixtureはそれぞれ一時Git repositoryを作り、global/system git configとauthor/committerを隔離する。ユーザーの実repositoryでwriteする設計ではない。',
 '- helperは差分位置を示すだけで、変更が欠陥を「生む・露出させる・悪化させる」という意味上の因果を証明しない。この判断は `reference/diff-mode.md` の人/agentのreview手順に残る。',
 '- この7ケースだけではdefault origin/HEAD/master、binary/typechange、複雑なpath/rename、JSON schema破損、Git config経由の挙動、出力先境界の全条件まで検証したとは言えない。これらは未検証範囲の記録であり、本担当は追加脆弱性の確定判定を行っていない。', '',
 '## 通常経路での検証と限界', '',
 '| 経路 | 基準commitでの挙動 | 実用上の意味 |', '|---|---|---|',
 '| root `make` | 既定はhelp | 検証は明示的に `make test` / `make check` を呼ぶ |',
 '| `make link` | payloadをsymlink。test/check依存なし | インストールだけで検証済みにはならない |',
 '| root `make test` | 全12のtestへ委譲。ONLYで限定可能 | 各スキル既存suiteを実行するが、コピー間gateはない |',
 '| root `make check` | 各 `check: test` を実行。1スキル失敗後もほかを実行し最後に集計 | 同スキルtestが失敗すると、そのcheckの後続整合性検査は走らない |',
 '| 個別check | frontmatter・参照存在/Read when・構文・sample render/contractなど | checkerの厳しさとsample contractを直接呼ぶ範囲はスキルにより異なる |',
 '| report完了条件 | SKILLのREPORT/Done whenはfresh contract checkを要求 | make checkの開発者検証と、ユーザーの実review output検証は別の入口 |',
 '| root GitHub workflow | `.github/workflows/pages.yml` のみ。siteの公開が対象 | この定義から12スキルのtest/checkは起動されない |',
 '| 各スキル下の旧workflow | privacy/prompt/prune/security/uxに配置 | root workflowからの参照なし。統合repoの通常Actions入口として接続された証拠はない |',
 '| browser/PDF | conditional skip、外部ツール、任意demo/別CI profileを持つ | unit suiteが通ったことだけで実browser/PDFまで検証済みとは言えない |', '',
 '### 検証の意味を越えて読まない', '',
 'doc参照checkerにはregexの対象パス・先頭語・Markdown linkの範囲などの差がある。存在するファイルを正しい局面で読み、agentが指示を忠実に実行し、所見の根拠が真実であることまでは静的な存在検査で保証できない。AST import抽出も条件付きimport・文字列やsubprocessで呼ぶ外部プログラムをすべて実行確認するものではない。CLI subcommand一覧はliteralのadd_parser呼出しを抽出したもので、ループ生成したコマンド等の全一覧としては扱わない。', '',
 'ソース自身にも検証限界が明記される。例: architecture README:159、data-integrity README:98、logic README:97、test-gap README:96はshape/consistencyと所見の真偽を区別する。security README:175/400およびreference/validation.md:174はrecord処理やprovenance markerの検証を検出精度の証明と区別する。diff-mode.md:81はdiff評価と全体評価を単純比較しないよう求める。', '',
 'この棚卸しの後続改善をdiffscopeの管理元と配布チェックに絞る判断は、完全一致・単独依存・全12で実行入口が揃うという証拠で支持できる。本文の短縮、異なるfindings/render/compare実装の統合、未精読資料の削除は、この証拠だけでは支持できない。', '',
 '## 作成ファイル', '',
 '- `inventory.md`: この棚卸し。',
 '- `inventory.json`: スキルごとの目的・入口・依存・境界・サイズ・reference条件・script/CLI/import・既存test入口を構造化。',
 '- `inventory.raw.json`: 基準commitからの生抽出（SKILL節、README、Makefile、AST metadata、全ハッシュ）。',
 '- `summary.json`: サイズ・ファイル数の簡易集計。',
 '- `files.tsv`: 全payloadファイルのサイズ・行数・SHA-256。',
 '- `inventory_extract.py` / `finalize_inventory.py`: 実行元のinventory bundleにある再生成用script。固定commitからの再測定と既存注記の描画を行い、対象repositoryへ書き込まない。手順は同bundleのREPRODUCTION.md。', '',
]
(OUT/'inventory.md').write_text('\n'.join(lines), encoding='utf-8')
print(json.dumps({'written':['inventory.json','inventory.md'],'totals':t,'unknown_python_imports':{s['name']:sorted({i for p in s['scripts'] for i in p['imports_other']}) for s in curated['skills']}},ensure_ascii=False,indent=2))
