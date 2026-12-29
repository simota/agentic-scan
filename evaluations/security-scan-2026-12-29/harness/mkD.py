"""Build condition D from B: the hunt text is removed from the default path; scripts are identical."""
import shutil, sys
from pathlib import Path
b, d = map(Path, sys.argv[1:3])
shutil.copytree(b, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
(d / "reference/hunt.md").unlink()
p = d / "SKILL.md"; s = p.read_text()
def sub(a, c):
    global s
    assert s.count(a) == 1, (a, s.count(a)); s = s.replace(a, c)
sub("the audited repository. Read `reference/hunt.md` before the code and\n`reference/record.md` before the first fragment. Together with this file they are\nenough", "the audited repository. Read `reference/record.md` before the first fragment.\nTogether with this file it is\nenough")
sub("2. **Hunt.** Follow `reference/hunt.md`: rules first, then the perspective\n   sweep. Read", "2. **Hunt.** Write down the rules this app states, find the paths that break\n   them, then consider each perspective listed in `reference/record.md`. Read")
p.write_text(s)
names = [l.split("|")[1].strip() for l in (b / "reference/hunt.md").read_text().split("## 3. Sweep")[1].split("\n## ")[0].splitlines() if l.startswith("| ")][1:]
p = d / "reference/record.md"; s = p.read_text()
sub("a perspective name from reference/hunt.md §3, exactly", "a perspective name from §3, exactly")
sub("All fifteen perspectives of `reference/hunt.md` §3 appear once, each with a", "Perspectives: " + ", ".join(names) + ".\nAll fifteen appear once, each with a")
p.write_text(s)
