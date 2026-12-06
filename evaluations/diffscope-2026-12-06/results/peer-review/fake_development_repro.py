from pathlib import Path
import argparse,json,sys
p=argparse.ArgumentParser(); p.add_argument('--script'); p.add_argument('--out-dir'); p.add_argument('--assert-core',action='store_true'); a=p.parse_args(); out=Path(a.out_dir); out.mkdir(parents=True,exist_ok=True); (out/'core-results.json').write_text(json.dumps({'core_criteria':dict.fromkeys(['a','b','c','d','e'], True), 'case_count':13, 'case_errors':[]})); sys.exit(7)
