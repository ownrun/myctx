import subprocess, sys

errors = []
for path in sorted(subprocess.check_output(["git", "ls-files", "*.rs"], text=True).splitlines()):
    lines = open(path).read().splitlines()
    i = 0
    while i < len(lines) and (lines[i].startswith("//!") or lines[i].startswith("#![") or lines[i].strip() == ""):
        i += 1
    if i >= len(lines) or not lines[i].startswith("use "):
        continue
    groups = []
    in_use = False
    prev_blank = False
    while i < len(lines):
        line = lines[i]
        if in_use:
            if line.rstrip().endswith(";"):
                in_use = False
            i += 1
            continue
        if line.startswith("use "):
            if line.startswith(("use std::", "use core::", "use alloc::")):
                g = 0
            elif line.startswith(("use crate::", "use super::", "use self::")):
                g = 2
            else:
                g = 1
            if groups:
                prev_g, prev_line = groups[-1]
                if g < prev_g:
                    errors.append(f"{path}:{i+1}: import group out of order (expected std -> external -> crate)")
                elif g != prev_g and not prev_blank:
                    errors.append(f"{path}:{i+1}: missing blank line between import groups")
                elif g == prev_g and prev_blank:
                    errors.append(f"{path}:{i+1}: unexpected blank line within import group")
            groups.append((g, i + 1))
            prev_blank = False
            if not line.rstrip().endswith(";"):
                in_use = True
            i += 1
        elif line.strip() == "":
            prev_blank = True
            i += 1
        else:
            break

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("Top-level import grouping OK across all crates.")
