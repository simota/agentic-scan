# 生成済み評価資産の復元

`bundle.tar.gz` は独立担当者が凍結した `bundle/` の完全なコピーです。タスク・正解・開始登録テンプレートを含みます。モデルの実行記録ではありません。親担当者はタスク内容と正解を読んでいません。

このディレクトリで以下を実行すると、`PROTOCOL.md` の入口を使用できます。

```bash
tar -xzf bundle.tar.gz
python3 prepare.py --verify
python3 grade.py --self-test --bundle bundle
python3 prepare.py --check-registration bundle/registration.template.json
```

最後のコマンドは、モデル・隔離基盤・観測方法が未登録のため現状では終了コード2です。これを採用試験の成功として扱わないでください。実行者にprivate・grader・他条件を提供せず、生成済みタスクの選択と条件間の実行順を開始前に固定する必要があります。
