import os, re, sys

files = sorted(os.listdir("migrations"))
ups, downs, bad = set(), set(), []
pat = re.compile(r"^(\d+_[a-z0-9_]+)\.(up|down)\.sql$")
for name in files:
    m = pat.match(name)
    if not m:
        bad.append(f"migrations/{name}: expected <version>_<desc>.up.sql or .down.sql")
        continue
    stem, kind = m.groups()
    (ups if kind == "up" else downs).add(stem)

for stem in sorted(ups - downs):
    bad.append(f"migrations/{stem}.up.sql: missing paired .down.sql")
for stem in sorted(downs - ups):
    bad.append(f"migrations/{stem}.down.sql: missing paired .up.sql")

if not ups or bad:
    print("\n".join(bad or ["migrations/: no migrations found"]), file=sys.stderr)
    sys.exit(1)
print(f"Migration up/down pairing OK ({len(ups)} reversible pairs).")
