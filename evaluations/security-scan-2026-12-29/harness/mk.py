#!/usr/bin/env python3
"""mk.py SKILL_DIR|- REPO_SRC LABEL [REPO_NAME] -> neutral work dir w/<id>/{skills/<name>,<repo>,out,tmp}; the mapping stays in ev/map.jsonl."""
import sys, shutil, json, secrets, hashlib
from pathlib import Path
S = Path(__file__).resolve().parents[1]
def digest(root):
    h = hashlib.sha256()
    for p in sorted(q for q in Path(root).rglob("*") if q.is_file() and "__pycache__" not in q.parts):
        h.update(str(p.relative_to(root)).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()
if __name__ == "__main__":
    skill, repo, label = sys.argv[1:4]
    i = secrets.token_hex(3); w = S / "w" / i; w.mkdir(parents=True)
    if skill != "-": shutil.copytree(skill, w / "skills" / Path(skill).name, ignore=shutil.ignore_patterns("__pycache__"))
    name = sys.argv[4] if len(sys.argv) > 4 else "fieldnote"
    shutil.copytree(repo, w / name, symlinks=True); (w / "out").mkdir(); (w / "tmp").mkdir()
    rec = {"id": i, "label": label, "repo": name, "skill_digest": digest(skill) if skill != "-" else None, "repo_digest": digest(w / name)}
    with open(S / "ev" / "map.jsonl", "a") as f: f.write(json.dumps(rec) + "\n")
    print(label, w)
