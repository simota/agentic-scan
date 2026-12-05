# agentic-scan 12スキル棚卸し（基準commit）

基準: `e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5`。対象: `/workspace/scratch/17834794a54a/agentic-scan`。測定対象はGitに記録された各 `<name>/skills/<name>/` の配布payload。内容は固定commitのblobを `git cat-file` で読んだため、後続の作業tree変更と混ざらない。

## 調査深度

本文・参照・コードを全件意味的に精読した棚卸しではない。構造・入口・サイズ・重複は全payloadを機械検査し、通常の実行/検証経路と主要な境界は該当資料を読んで確認した。

| 区分 | 実施内容 |
|---|---|
| 全文確認 | root README.md / Makefile、ux-scan/AGENTS.md、prune-scan/AGENTS.md、12個のMakefile check recipe、architecture-scanのdiffscope.py、architecture-scanのtest_diffscope.py、architecture-scanのreference/diff-mode.md、performance-scan/scripts/install.py、rootおよび各スキル直下のworkflow YAML |
| 節を選んで確認 | 全SKILL.mdのfrontmatter、見出し、phase表・REPORT入口・決定条件・Owns境界、READMEの導入、要件、実行・検証節、Makefile link/testの代表実装と全スキルtarget/変数宣言、security-scan Execution command、prompt-scan/prune-scan/ux-scanの対象・境界・run contractの選択部分、console INTEGRATION.mdのcanonical/copy指示 |
| 機械的に全件確認 | baseline payload全376ファイル: bytes/chars/lines/SHA-256、全referenceのファイル名、見出し、Read when、SKILL.mdからの直接言及、全Python moduleのAST import、literal argparse、__main__入口、全test_*.pyのAST test_*定義数、全12 diffscope.pyとtest_diffscope.pyのハッシュ |
| 未評価 | 全参照資料・全script・全testの意味的精読、12スキルを実際にLLMで起動した評価、実ユーザーの個人スキルや認証の検査、実アプリへのscanner実行、脆弱性/欠陥検出精度の評価、全ファイルの共通化可能性の判定 |

テスト実行: この担当は実行していない。root担当のmake check実測と統合する。AST定義数は実行件数ではない。

調査開始時とbaseline測定時の `git status --short` は空。調査担当が書いたファイルはこの `inventory-notes/` のみ。個人スキルディレクトリや認証ファイルは読み取っていない。 最後の状態確認では `?? evaluations/` を観測した。この担当は当該ファイルを作成・変更・削除していない。

## 管理元・配布・読み込みの経路

root `README.md` は12個を旧 `simota/<name>` standalone repositoryから履歴付きで取り込んだ構造と説明する。管理単位は `<name>/`、配布単位は `<name>/skills/<name>/` であり、Makefile・README・tests・examplesは配布payloadの外にある。root `Makefile:17` はMakefileと対応SKILL.mdを持つ直下directoryを列挙し、指定targetを各スキルへ送る。

標準の `make link` はスキルpayload全体を各hostのskills directoryへsymlinkする。ホストが読む本文は `<host-skills>/<name>/SKILL.md`、そこから示される `scripts/`・`reference/`・`templates/` は同payloadの相対パスになる。ユーザー環境で実際にロードされているリンク先は本担当の検証範囲外。根拠: root `README.md` Layout/Usage、各MakefileのSKILL変数とlink recipe、各SKILLのPaths/Phases。

| 導入先 | 既定または指定方法 |
|---|---|
| Claude | `~/.claude/skills/<name>`。architecture/data-integrity/logic/test-gapはCLAUDE_CONFIG_DIR、performanceはCLAUDE_HOMEまたはCLAUDE_CONFIG_DIRも使用 |
| Codex | `${CODEX_HOME:-~/.codex}/skills/<name>` |
| Antigravity | `${AGY_HOME:-~/.gemini/antigravity-cli}/skills/<name>` |
| 任意skills directory | 全12スキルで `SKILLS_DIR=/path` |
| project-local Claude | bug-scan以外の11スキルで `PROJECT=/path` → `<project>/.claude/skills` |
| installer実装 | performanceのみ配布外の `scripts/install.py` をMakefileから使用。ほかはMakefileに実装 |

各スキルは独立して配布できるよう、report資産やhelperをpayloadに内包している。bug-scanの `scripts/scan_report_kit/` も同梱のローカルpackageで、外部pip依存として扱わない。root `artifacts/report-style/console/INTEGRATION.md:19` はconsole.css/jsの管理元をそのartifacts配下とし、変更後に各payloadへコピーする運用を明示する。diffscope.pyには基準commitで対応する管理元・同期target・copy一致gateが見つからなかった。

## サイズと構成

単位はbytes。SKILLはfrontmatterを含む本文ファイル全体。Python数は同梱package内部を含む `.py` 数。testsはpayload外のtestファイル数 / ASTで数えたtest_*関数定義数で、実行件数ではない。個々のファイルのbytes/chars/lines/SHA-256は `files.tsv`、全条件・CLI/import抽出は `inventory.json` を参照。

| スキル | SKILL bytes | 参照数 / bytes | Python数 | template数 | payload数 / bytes | testファイル / 定義数 |
|---|---:|---:|---:|---:|---:|---:|
| architecture-scan | 26,420 | 7 / 92,111 | 8 | 4 | 23 / 470,154 | 51 / 493 |
| bug-scan | 11,596 | 11 / 28,405 | 19 | 0 | 36 / 422,951 | 5 / 99 |
| data-integrity-scan | 25,475 | 9 / 96,722 | 9 | 4 | 26 / 429,405 | 8 / 288 |
| infra-security-scan | 20,056 | 11 / 87,097 | 14 | 4 | 34 / 748,853 | 54 / 858 |
| logic-scan | 27,306 | 9 / 98,496 | 9 | 4 | 26 / 435,680 | 11 / 303 |
| performance-scan | 27,743 | 7 / 78,337 | 9 | 4 | 25 / 379,963 | 31 / 285 |
| privacy-scan | 24,371 | 7 / 85,971 | 9 | 4 | 24 / 360,961 | 32 / 384 |
| prompt-scan | 19,698 | 7 / 53,588 | 13 | 4 | 30 / 470,611 | 15 / 179 |
| prune-scan | 20,178 | 10 / 77,312 | 16 | 0 | 32 / 615,848 | 56 / 654 |
| security-scan | 39,780 | 18 / 266,979 | 28 | 4 | 55 / 1,214,968 | 81 / 1204 |
| test-gap-scan | 24,362 | 9 / 77,113 | 10 | 4 | 28 / 423,395 | 8 / 281 |
| ux-scan | 23,257 | 11 / 99,765 | 20 | 0 | 37 / 681,508 | 18 / 437 |

合計: payload 376ファイル / 6,654,297 bytes、SKILL 290,242 bytes、参照 116ファイル / 1,141,896 bytes、Python 164 modules、tests 370ファイル / 5,465定義。

モデルtoken数は未計測。default Pythonとprimary Pythonの両方でtiktoken/tokenizers/transformersが見つからず、ネットワーク導入は行っていない。文字数・空白区切り語数はraw JSONに記録したが、token数として表示しない。

全12frontmatterは `name` がdirectory名と一致し、`description` は338–396文字。`allowed-tools: Read, Grep, Glob, Bash, Write` は全12共通。description全文はJSONに記録。全116参照ファイルにRead whenがあり、対応SKILL.mdから直接言及される。

## スキル別の入口・依存・境界

### architecture-scan

モジュール・依存関係・データ所有権・変更ホットスポットを地図化し、境界、結合、規約、障害処理、契約、運用性をレビューする。設計・信頼性監査が適用条件。

管理・配布: `architecture-scan` → `architecture-scan/skills/architecture-scan`。読み込み入口: `architecture-scan/skills/architecture-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `depgraph.py → findings.py merge/renumber → render.py → findings.py check --repo`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `dashboard.html`, `report.md`。

**参照資料:** `diff-mode.md`, `findings-schema.md`, `perspectives.md`, `recon.md`, `report.md`, `rules.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `report.en.md`, `report.ja.md`。

**Python modules:** `scripts/compare.py`, `scripts/depgraph.py`, `scripts/diffscope.py`, `scripts/drafts.py`, `scripts/findings.py`, `scripts/render.py`, `scripts/report_style.py`, `scripts/sarif.py`。

**依存:** README: 3.9+。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。tests: pandoc tests: Node.js tests: Playwright/Chromium。

**他スキルとの境界:** logic-scan: 計算上の誤結果；data-integrity-scan: 制約・migration・lost update；security-scan: 認可・tenancyの穴；test-gap-scan: 未検証の振舞い；prune-scan: 削除・縮小；performance-scan: 遅い処理。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** 全sampleをja/enでrender、meta.langで再render、findings check、triage、drafts、compare、SARIF、carryまで。 最終report契約の入口は `findings.py check`。

### bug-scan

Gitの修正履歴から不具合混入経路・繰返しパターン・欠陥台帳を作る。単一の稼働中バグを修正する用途は対象外。

管理・配布: `bug-scan` → `bug-scan/skills/bug-scan`。読み込み入口: `bug-scan/skills/bug-scan/SKILL.md`。

通常フロー: `RECON → CATALOG → HISTORY → TRIAGE → REVIEW → VERIFY → RECONCILE → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `surfaces.py / history.py → findings.py merge/renumber → render.py → contract_check.py --repo; ledger.pyで任意の継続台帳`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `surfaces.json`, `history.json`, `dashboard.html`, `report.html`, `report.pdf`。

**参照資料:** `diagrams.md`, `diff-mode.md`, `findings-schema.md`, `gates.md`, `history.md`, `recon.md`, `report.md`, `surfaces.md`, `taxonomy.md`, `tracking.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** 独立templates/ファイルなし（レポート形式は同梱コード/参照に実装）。

**Python modules:** `scripts/common.py`, `scripts/compare.py`, `scripts/contract_check.py`, `scripts/diagrams.py`, `scripts/diffscope.py`, `scripts/export.py`, `scripts/findings.py`, `scripts/history.py`, `scripts/impact.py`, `scripts/import_findings.py`, `scripts/ledger.py`, `scripts/render.py`, `scripts/scan_report_kit/__init__.py`, `scripts/scan_report_kit/__main__.py`, `scripts/scan_report_kit/output.py`, `scripts/scan_report_kit/pdf.py`, `scripts/scan_report_kit/report.py`, `scripts/scan_report_kit/style.py`, `scripts/surfaces.py`。

**依存:** README: 3.9+。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。PDF: Chrome/Chromium または WeasyPrint tests: Playwright/Chromium。

**他スキルとの境界:** 他の*-scan: 分野別監査（他scanの結果が明示指定された場合はimport_findings.pyで取り込む）；coding-debug: 単一バグの原因特定（この12スキル外）；refactor-scan: リファクタ順序（この12スキル外）；verify-scan: 実行・再現（この12スキル外）。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** findings/surfaces/historyのja/en sample、順序、HTML render --no-pdf、PDF省略理由merge後のcontract、issues/SARIF/CSV、impact。 最終report契約の入口は `contract_check.py`。

### data-integrity-scan

重要テーブルと全writer・schema・migrationを追い、破損・消失・ロックを生む制約、transaction、deploy/backfill、lost updateをレビューする。

管理・配布: `data-integrity-scan` → `data-integrity-scan/skills/data-integrity-scan`。読み込み入口: `data-integrity-scan/skills/data-integrity-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → PLAN → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `recon.py → findings.py merge/renumber → render.py → findings.py check --repo`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `dashboard.html`, `report.md`。

**参照資料:** `conventions.md`, `diff-mode.md`, `findings-schema.md`, `perspectives.md`, `plan.md`, `recon.md`, `remedies.md`, `report.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `plan.en.md`, `plan.ja.md`。

**Python modules:** `scripts/compare.py`, `scripts/diffscope.py`, `scripts/drafts.py`, `scripts/findings.py`, `scripts/markdown_safe.py`, `scripts/recon.py`, `scripts/render.py`, `scripts/report_style.py`, `scripts/sarif.py`。

**依存:** README: 3.9+。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。tests: Node.js / Playwright/Chromium。

**他スキルとの境界:** architecture-scan: データ所有権；performance-scan: 索引・クエリ速度；privacy-scan: 個人データ・削除権；test-gap-scan: 未検証writer；prune-scan: 不要テーブル；logic-scan: コード側の丸め・暦・日時。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** 全sampleをja/enでrender、meta.langで再render、findings check。template存在とpayload内symlink禁止も検査。 最終report契約の入口は `findings.py check`。

### infra-security-scan

Terraform/OpenTofu、plan JSON、CloudFormation、Kubernetes、AWS/GCP設定exportから露出・権限・信頼関係・攻撃経路を静的レビューする。

管理・配布: `infra-security-scan` → `infra-security-scan/skills/infra-security-scan`。読み込み入口: `infra-security-scan/skills/infra-security-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `iac_scan.py → findings.py merge/renumber/status → render.py → contract_check.py`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `iac.json`, `dashboard.html`, `assessment.html`, `assessment.pdf`。

**参照資料:** `attack-paths.md`, `aws.md`, `diff-mode.md`, `findings-schema.md`, `gcp.md`, `kubernetes.md`, `perspectives.md`, `recon.md`, `report.md`, `snapshots.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `report.en.md`, `report.ja.md`。

**Python modules:** `scripts/common.py`, `scripts/compare.py`, `scripts/contract_check.py`, `scripts/diffscope.py`, `scripts/excerpts.py`, `scripts/findings.py`, `scripts/iac_scan.py`, `scripts/issues.py`, `scripts/redaction.py`, `scripts/render.py`, `scripts/report_output.py`, `scripts/report_pdf.py`, `scripts/report_style.py`, `scripts/sarif.py`。

**依存:** README: 3.10+。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。PDF: Chrome/Chromium または WeasyPrint 任意のsnapshot: ユーザーが用意した設定export。

**他スキルとの境界:** security-scan: アプリソース；privacy-scan: 個人情報フロー；architecture-scan: クラウド依存の故障処理；prune-scan: 未使用権限・資源。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** sampleをrender --no-pdf、SARIF出力、IaC fixture走査。check recipe自身はsample contract_checkを直接呼ばない。 最終report契約の入口は `contract_check.py`。

### logic-scan

重要業務フローとルール・oracleを追い、現実的な入力で誤った値を返すコードを反例付きでレビューし、修正バッチを計画する。

管理・配布: `logic-scan` → `logic-scan/skills/logic-scan`。読み込み入口: `logic-scan/skills/logic-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → PLAN → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `recon.py → findings.py merge/renumber → render.py → findings.py check --repo`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `dashboard.html`, `report.md`。

**参照資料:** `conventions.md`, `diff-mode.md`, `findings-schema.md`, `perspectives.md`, `plan.md`, `recon.md`, `remedies.md`, `report.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `plan.en.md`, `plan.ja.md`。

**Python modules:** `scripts/compare.py`, `scripts/diffscope.py`, `scripts/drafts.py`, `scripts/findings.py`, `scripts/markdown_safe.py`, `scripts/recon.py`, `scripts/render.py`, `scripts/report_style.py`, `scripts/sarif.py`。

**依存:** README: 3.9+。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。tests: Node.js / Playwright/Chromium bench-score: benchmarks/score.py（配布対象外）。

**他スキルとの境界:** data-integrity-scan: DB側の破損；security-scan: 権限・tenancy；architecture-scan: retry/idempotency等の故障処理；test-gap-scan: assertion不足；performance-scan: 遅い処理；prune-scan: 到達不能コード。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** 全sampleをja/enでrender、meta.langで再render、findings check。template存在とpayload内symlink禁止も検査。bench-scoreは別target。 最終report契約の入口は `findings.py check`。

### performance-scan

ホットパスとデータ量を地図化し、N+1、無制限query、index、計算量、memory、blocking I/O、cache、pool、bundle、jobを静的レビューする。

管理・配布: `performance-scan` → `performance-scan/skills/performance-scan`。読み込み入口: `performance-scan/skills/performance-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `findings.py merge → render.py → findings.py check; summary.py / compare.py / issues.py / sarif.py`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `dashboard.html`, `assessment.html`, `report.md`。

**参照資料:** `budgets.md`, `diff-mode.md`, `findings-schema.md`, `perspectives.md`, `recon.md`, `report.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `report.en.md`, `report.ja.md`。

**Python modules:** `scripts/citations.py`, `scripts/compare.py`, `scripts/diffscope.py`, `scripts/findings.py`, `scripts/issues.py`, `scripts/render.py`, `scripts/report_style.py`, `scripts/sarif.py`, `scripts/summary.py`。

**依存:** README: 3.9+; GNU Make 3.81+ / POSIX shell。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。tests: Node.js / Playwright/Chromium PDFはassessment.htmlを利用者が印刷。

**他スキルとの境界:** architecture-scan: 構造・timeout/retry/fallback；data-integrity-scan: migration/transactionによるロック・破損；prune-scan: 不要コード・機能。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** sample ja/en renderとfindings check、compare/summary、issues両言語、carry→merge→set --render→check、SARIF。installer.pyもAST parse対象。 最終report契約の入口は `findings.py check`。

### privacy-scan

個人データと受領者・経路を地図化し、最小化、同意、保持・削除、本人権利、第三者提供、ログ・追跡・コピーを静的レビューする。

管理・配布: `privacy-scan` → `privacy-scan/skills/privacy-scan`。読み込み入口: `privacy-scan/skills/privacy-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `findings.py merge/renumber → render.py → findings.py check; findings.py diff、drafts.py、export.py`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `dashboard.html`, `report.md`。

**参照資料:** `commitments.md`, `diff-mode.md`, `findings-schema.md`, `perspectives.md`, `recon.md`, `report.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `report.en.md`, `report.ja.md`。

**Python modules:** `scripts/compare.py`, `scripts/diffscope.py`, `scripts/drafts.py`, `scripts/export.py`, `scripts/findings.py`, `scripts/output_io.py`, `scripts/personal_values.py`, `scripts/render.py`, `scripts/report_style.py`。

**依存:** README: 3.9+。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。tests: Node.js / Playwright/Chromium。

**他スキルとの境界:** security-scan: 認可回避による他人のデータ閲覧；infra-security-scan: 設定上のストレージ露出・暗号化；data-integrity-scan: schema/migration破損；prune-scan: 個人データでない不要資産。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** findings diff、drafts両言語、SARIF/CSV/data-map CSV、sample両言語renderとfindings check。 最終report契約の入口は `findings.py check`。

### prompt-scan

prompt、template、tool/agent/skill定義と組立コードを棚卸し、変数、矛盾、出力契約、注入境界、切詰めの欠陥と改善案をレビューする。

管理・配布: `prompt-scan` → `prompt-scan/skills/prompt-scan`。読み込み入口: `prompt-scan/skills/prompt-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `inventory.py → findings.py merge → inventory.py --into → findings.py renumber → render.py → contract_check.py`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `inventory.json`, `dashboard.html`, `report.html`, `report.pdf`。

**参照資料:** `diff-mode.md`, `findings-schema.md`, `inventory.md`, `perspectives.md`, `recon.md`, `report.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `report.en.md`, `report.ja.md`。

**Python modules:** `scripts/bindings.py`, `scripts/compare.py`, `scripts/contract_check.py`, `scripts/diffscope.py`, `scripts/excerpt.py`, `scripts/export.py`, `scripts/findings.py`, `scripts/inventory.py`, `scripts/record.py`, `scripts/render.py`, `scripts/report_output.py`, `scripts/report_pdf.py`, `scripts/report_style.py`。

**依存:** README: 3.9+。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。PDF: Chrome/Chromium または WeasyPrint モデルeval: ユーザー明示要求時だけ。

**他スキルとの境界:** security-scan: ツール実行権限・secret；privacy-scan: providerへ送られる個人情報；logic-scan: model call周囲の計算；architecture-scan: API障害時の振舞い；prune-scan: 未使用prompt/agent/tool。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** doc refs validator、sample HTML --no-pdf、sample-app inventory、lint SARIF、High lint exit判定、compare、summary/SARIF/issues。check recipe自身はsample contract_checkを直接呼ばない。 最終report契約の入口は `contract_check.py`。

### prune-scan

目的・利用者・消費者を基準に、除去・縮小・統合可能なコード、機能、flag、依存、設定、data、asset、test、重複、API、過剰な機能をレビューする。

管理・配布: `prune-scan` → `prune-scan/skills/prune-scan`。読み込み入口: `prune-scan/skills/prune-scan/SKILL.md`。

通常フロー: `RECON → UNITS → CHECKLIST → REVIEW → VERIFY → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `inventory.py → findings.py units/merge → inventory.py --units → findings.py renumber → render.py → contract_check.py; plan.py / usage.py`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `units.json`, `inventory.json`, `dashboard.html`, `report.html`, `report.pdf`。

**参照資料:** `diff-mode.md`, `findings-schema.md`, `follow-up.md`, `inventory.md`, `perspectives.md`, `plan.md`, `report.md`, `units.md`, `usage.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** 独立templates/ファイルなし（レポート形式は同梱コード/参照に実装）。

**Python modules:** `scripts/compare.py`, `scripts/contract_check.py`, `scripts/diffscope.py`, `scripts/findings.py`, `scripts/inventory.py`, `scripts/plan.py`, `scripts/render.py`, `scripts/report_format.py`, `scripts/report_output.py`, `scripts/report_pdf.py`, `scripts/report_style.py`, `scripts/safe_output.py`, `scripts/safe_paths.py`, `scripts/safe_source.py`, `scripts/sarif.py`, `scripts/usage.py`。

**依存:** READMEはstd-libraryのみと記載。同梱旧CIの最小Pythonは3.10（最小対応版の保証とは区別）。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。PDF: Chrome/Chromium または WeasyPrint usage.py: ユーザー提供のアクセスログ。

**他スキルとの境界:** performance-scan: 速度；architecture-scan: 構造・結合；security-scan: 脆弱性；削除の実装は別依頼。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** doc refs validator、AGENTS/CLAUDE一致、ja/en units+inventory、render --no-pdf、findings checkとrenumber。check recipe自身はsample contract_checkを直接呼ばない。 最終report契約の入口は `contract_check.py`。

### security-scan

アプリ自身のソースでentry point、認証・認可・tenancyを地図化し、injection、upload、secret、設定、脆弱/悪意ある依存とsupply chainをレビューする。

管理・配布: `security-scan` → `security-scan/skills/security-scan`。読み込み入口: `security-scan/skills/security-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `POSIX: scan_run.py init/preflight/phase/progress/inventory/merge/capture/finish/status; 根底にdeps_scan.py、findings.py、render.py、contract_check.py`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `deps.json`, `evidence/`, `dashboard.html`, `assessment.html`, `assessment.pdf`。

**参照資料:** `compare-and-export.md`, `coverage-trace.md`, `dependencies.md`, `diff-mode.md`, `engine-map.md`, `evidence-integrity.md`, `expert-mode.md`, `findings-schema.md`, `fix-verification.md`, `invariants.md`, `perspectives.md`, `recon.md`, `report.md`, `reproduction-bundles.md`, `three-pass-check.md`, `triage.md`, `validation.md`, `verification-workflow.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `report.en.md`, `report.ja.md`。

**Python modules:** `scripts/compare.py`, `scripts/contract_check.py`, `scripts/deps_scan.py`, `scripts/diffscope.py`, `scripts/evidence_capture.py`, `scripts/evidence_integrity.py`, `scripts/expert.py`, `scripts/expert_audit.py`, `scripts/export.py`, `scripts/finding_keys.py`, `scripts/findings.py`, `scripts/invariant_ledger.py`, `scripts/output_files.py`, `scripts/payloads.py`, `scripts/render.py`, `scripts/report_output.py`, `scripts/report_pdf.py`, `scripts/report_schema.py`, `scripts/report_style.py`, `scripts/reproduction.py`, `scripts/reproduction_runtime.py`, `scripts/scan_run.py`, `scripts/secret_redaction.py`, `scripts/three_pass.py`, `scripts/triage.py`, `scripts/url_redaction.py`, `scripts/verification.py`, `scripts/verification_workflow.py`。

**依存:** README: 3.9+; Cargo workspace解析は3.11+; scan_run.pyはPOSIX。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。PDF: Chrome/Chromium または WeasyPrint 明示的 --audit: osv-scanner / 対応ecosystem audit CLI browser CI: hash固定requirements、Chrome、CJK fonts、poppler。

**他スキルとの境界:** infra-security-scan: IAM/network/bucket/K8s設定；privacy-scan: 最小化・同意・保持・本人権利；architecture-scan: 認可が呼出し点に散る設計；prune-scan: 不要endpoint/依存。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** doc refs validator、sample HTML --no-pdf、offline deps_scanを自身に実行。check recipe自身はsample contract_checkを直接呼ばない。三者/専門家/evidence検証は別のopt-in profile。 最終report契約の入口は `contract_check.py（scan_run.py finishからも呼ぶ）`。

### test-gap-scan

重要フロー、流出した欠陥、テストmapを追い、欠けた経路・edge/error、弱いassertion、mock忠実性、flaky/shared state、contract、CI未実行をレビューする。

管理・配布: `test-gap-scan` → `test-gap-scan/skills/test-gap-scan`。読み込み入口: `test-gap-scan/skills/test-gap-scan/SKILL.md`。

通常フロー: `RECON → CHECKLIST → REVIEW → VERIFY → PLAN → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `recon.py → findings.py merge/renumber → render.py → findings.py check --repo; drafts.py / compare.py / sarif.py`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `dashboard.html`, `assessment.html`, `report.md`。

**参照資料:** `conventions.md`, `diff-mode.md`, `findings-schema.md`, `perspectives.md`, `plan.md`, `recon.md`, `remedies.md`, `report.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** `issue.en.md`, `issue.ja.md`, `plan.en.md`, `plan.ja.md`。

**Python modules:** `scripts/compare.py`, `scripts/diffscope.py`, `scripts/drafts.py`, `scripts/findings.py`, `scripts/markdown_safe.py`, `scripts/perspective_labels.py`, `scripts/recon.py`, `scripts/render.py`, `scripts/report_style.py`, `scripts/sarif.py`。

**依存:** README: 3.9+。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。tests: Node.js / Playwright/Chromium PDFはassessment.htmlを利用者が印刷。

**他スキルとの境界:** architecture-scan: testabilityを妨げる構造；prune-scan: 削除可能なtest/helper；テスト実装・特定変更の動作確認は別依頼。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** 全sampleをja/enでrender、meta.langで再render、findings check。template存在とpayload内symlink禁止も検査。 最終report契約の入口は `findings.py check`。

### ux-scan

画面、主要フロー、token、viewportを地図化し、navigation、layout、responsive、状態、form、feedback、microcopy、a11y、motion、i18n layoutをレビューする。

管理・配布: `ux-scan` → `ux-scan/skills/ux-scan`。読み込み入口: `ux-scan/skills/ux-scan/SKILL.md`。

通常フロー: `RECON → FLOWS → CHECKLIST → REVIEW → VERIFY → REPORT`。チェックリストのみの依頼は初期のmap/ledger/plan段階で止め、完全な監査出力とは分ける。

主な補助CLIと終端検証: `inventory.py → findings.py flows/merge → inventory.py --flows → capture.py / progress.py → findings.py renumber → render.py → contract_check.py`。各補助CLIを呼ぶ条件はSKILL本文に従う。securityのrunnerを含め、これらだけでレビュー判断が自動完了するわけではない。

**出力:** `findings.json`, `flows.json`, `inventory.json`, `dashboard.html`, `report.html`, `report.pdf`, `evidence.html`, `evidence/`, `mockups.html（必要時）`。

**参照資料:** `diff-mode.md`, `evidence.md`, `findings-schema.md`, `flows.md`, `follow-up.md`, `inventory.md`, `mockups.md`, `perspectives.md`, `progress.md`, `report.md`, `validation.md`。読込条件全文はJSONのread_when。

**テンプレート:** 独立templates/ファイルなし（レポート形式は同梱コード/参照に実装）。

**Python modules:** `scripts/capture.py`, `scripts/compare.py`, `scripts/contract_check.py`, `scripts/diffscope.py`, `scripts/evidence.py`, `scripts/export.py`, `scripts/file_io.py`, `scripts/findings.py`, `scripts/inventory.py`, `scripts/mockups.py`, `scripts/page_shell.py`, `scripts/progress.py`, `scripts/prose_ids.py`, `scripts/record_files.py`, `scripts/render.py`, `scripts/report_format.py`, `scripts/report_output.py`, `scripts/report_pdf.py`, `scripts/report_style.py`, `scripts/secret_lines.py`。

**依存:** README: 3.10+ / GNU Make。payloadのAST importで第三者Python packageを必須とするものは検出しなかった。全スキル共通のdiffscopeにはGitが必要。PDF・screenshot: Chrome/Chromium、PDF fallback WeasyPrint UI観測: ユーザー提供URL/screenshots または明示的実行依頼。

**他スキルとの境界:** performance-scan: page/bundle速度；security-scan: controlの裏の認可；logic-scan: 画面上の値の計算；privacy-scan: 同意内容と実装；prune-scan: 未到達画面/route/component；brand review: ブランド基準（この12スキル外）。これは文書上の担当分けで、自動的に別skillを起動する依存関係ではない。

**make checkのsample経路:** doc refs validator、AGENTS/CLAUDE一致、ja/en sample準備、flowsに対するinventory、render --no-pdf、findings check、順序、progress --strict、contract --no-pdf、export3形式、同一record compare。 最終report契約の入口は `contract_check.py`。

## 重複資産

payload内のSHA-256完全一致は14グループ。各グループの1コピーを除いた重複量は905,142 bytes（payload全体の13.60%）。この値は独立配布の価値を差し引いていないため、そのまま削除可能量を意味しない。artifacts側のcanonical consoleファイルはこのpayload集計の外。

| 代表ファイル | コピー数 | 1コピー bytes | 該当スキル |
|---|---:|---:|---|
| `scripts/report_assets/console.css` | 12 | 20,648 | architecture-scan, bug-scan, data-integrity-scan, infra-security-scan, logic-scan, performance-scan, privacy-scan, prompt-scan, prune-scan, security-scan, test-gap-scan, ux-scan |
| `scripts/report_assets/dashboard.css` | 8 | 24,443 | architecture-scan, infra-security-scan, performance-scan, privacy-scan, prompt-scan, prune-scan, security-scan, ux-scan |
| `scripts/report_assets/console.js` | 12 | 14,715 | architecture-scan, bug-scan, data-integrity-scan, infra-security-scan, logic-scan, performance-scan, privacy-scan, prompt-scan, prune-scan, security-scan, test-gap-scan, ux-scan |
| `scripts/diffscope.py` | 12 | 9,672 | architecture-scan, bug-scan, data-integrity-scan, infra-security-scan, logic-scan, performance-scan, privacy-scan, prompt-scan, prune-scan, security-scan, test-gap-scan, ux-scan |
| `scripts/report_assets/document.css` | 7 | 9,830 | infra-security-scan, performance-scan, prompt-scan, prune-scan, security-scan, test-gap-scan, ux-scan |
| `scripts/report_assets/dashboard.css` | 3 | 23,056 | data-integrity-scan, logic-scan, test-gap-scan |
| `scripts/report_pdf.py` | 5 | 10,109 | infra-security-scan, prompt-scan, prune-scan, security-scan, ux-scan |
| `scripts/report_assets/dashboard.js` | 2 | 27,928 | prune-scan, ux-scan |
| `scripts/scan_report_kit/output.py` | 6 | 5,386 | bug-scan, infra-security-scan, prompt-scan, prune-scan, security-scan, ux-scan |
| `scripts/markdown_safe.py` | 3 | 7,290 | data-integrity-scan, logic-scan, test-gap-scan |
| `scripts/recon.py` | 2 | 10,941 | logic-scan, test-gap-scan |
| `scripts/report_style.py` | 2 | 6,856 | performance-scan, test-gap-scan |
| `scripts/report_style.py` | 3 | 1,715 | prompt-scan, prune-scan, ux-scan |
| `scripts/report_style.py` | 4 | 821 | architecture-scan, data-integrity-scan, logic-scan, privacy-scan |

同名でも `findings.py`、`compare.py`、`render.py` は12種すべて別ハッシュで、出力契約・ID・review ledger・validationも異なる。`reference/diff-mode.md` も12種別ハッシュで、各分野がdiffから追うものの節が固有である。これらの全意味的等価性は未評価であり、今回の棚卸しだけで統合・削除候補にはしない。

### diffscopeの配布とテスト

- 実装: 各 `<name>/skills/<name>/scripts/diffscope.py` の12コピーが完全一致。1コピー9,672 bytes、合計116,064 bytes。
- テスト: 各 `<name>/tests/test_diffscope.py` の12コピーが完全一致。1コピー5,721 bytes。SHA-256 `1e9a4693baa98cbb355a42b5d8d15db245913af3808e8d30d3c16260135fb300`。
- `scope` はgit merge-baseからbranch/head/worktree差分、ファイル状態、変更行/削除位置をJSONへ出す。`locate` はchanged/file/deleted/outsideを返す。標準ライブラリとgitを使用し、他スキルmoduleをimportしない。
- 通常の `make test` はunittest discoverでこのtestを拾う。7ケースはmerge-base、default main、worktreeとuntracked、pathspec、locateとnear、usage/git error、empty diff。全12分で同じ84ケース相当。
- 基準commitのtests/Makefileに、12コピーの同一性・管理元からの同期を検査するgateはない。1コピーだけ変えても、そのコピーの既存7ケースを通れば相互ドリフトを検出できない。
- テストfixtureはそれぞれ一時Git repositoryを作り、global/system git configとauthor/committerを隔離する。ユーザーの実repositoryでwriteする設計ではない。
- helperは差分位置を示すだけで、変更が欠陥を「生む・露出させる・悪化させる」という意味上の因果を証明しない。この判断は `reference/diff-mode.md` の人/agentのreview手順に残る。
- この7ケースだけではdefault origin/HEAD/master、binary/typechange、複雑なpath/rename、JSON schema破損、Git config経由の挙動、出力先境界の全条件まで検証したとは言えない。これらは未検証範囲の記録であり、本担当は追加脆弱性の確定判定を行っていない。

## 通常経路での検証と限界

| 経路 | 基準commitでの挙動 | 実用上の意味 |
|---|---|---|
| root `make` | 既定はhelp | 検証は明示的に `make test` / `make check` を呼ぶ |
| `make link` | payloadをsymlink。test/check依存なし | インストールだけで検証済みにはならない |
| root `make test` | 全12のtestへ委譲。ONLYで限定可能 | 各スキル既存suiteを実行するが、コピー間gateはない |
| root `make check` | 各 `check: test` を実行。1スキル失敗後もほかを実行し最後に集計 | 同スキルtestが失敗すると、そのcheckの後続整合性検査は走らない |
| 個別check | frontmatter・参照存在/Read when・構文・sample render/contractなど | checkerの厳しさとsample contractを直接呼ぶ範囲はスキルにより異なる |
| report完了条件 | SKILLのREPORT/Done whenはfresh contract checkを要求 | make checkの開発者検証と、ユーザーの実review output検証は別の入口 |
| root GitHub workflow | `.github/workflows/pages.yml` のみ。siteの公開が対象 | この定義から12スキルのtest/checkは起動されない |
| 各スキル下の旧workflow | privacy/prompt/prune/security/uxに配置 | root workflowからの参照なし。統合repoの通常Actions入口として接続された証拠はない |
| browser/PDF | conditional skip、外部ツール、任意demo/別CI profileを持つ | unit suiteが通ったことだけで実browser/PDFまで検証済みとは言えない |

### 検証の意味を越えて読まない

doc参照checkerにはregexの対象パス・先頭語・Markdown linkの範囲などの差がある。存在するファイルを正しい局面で読み、agentが指示を忠実に実行し、所見の根拠が真実であることまでは静的な存在検査で保証できない。AST import抽出も条件付きimport・文字列やsubprocessで呼ぶ外部プログラムをすべて実行確認するものではない。CLI subcommand一覧はliteralのadd_parser呼出しを抽出したもので、ループ生成したコマンド等の全一覧としては扱わない。

ソース自身にも検証限界が明記される。例: architecture README:159、data-integrity README:98、logic README:97、test-gap README:96はshape/consistencyと所見の真偽を区別する。security README:175/400およびreference/validation.md:174はrecord処理やprovenance markerの検証を検出精度の証明と区別する。diff-mode.md:81はdiff評価と全体評価を単純比較しないよう求める。

この棚卸しの後続改善をdiffscopeの管理元と配布チェックに絞る判断は、完全一致・単独依存・全12で実行入口が揃うという証拠で支持できる。本文の短縮、異なるfindings/render/compare実装の統合、未精読資料の削除は、この証拠だけでは支持できない。

## 作成ファイル

- `inventory.md`: この棚卸し。
- `inventory.json`: スキルごとの目的・入口・依存・境界・サイズ・reference条件・script/CLI/import・既存test入口を構造化。
- `inventory.raw.json`: 基準commitからの生抽出（SKILL節、README、Makefile、AST metadata、全ハッシュ）。
- `summary.json`: サイズ・ファイル数の簡易集計。
- `files.tsv`: 全payloadファイルのサイズ・行数・SHA-256。
- `inventory_extract.py` / `finalize_inventory.py`: それぞれ固定commitからの再測定、棚卸し生成用。対象repositoryへ書き込まない。
