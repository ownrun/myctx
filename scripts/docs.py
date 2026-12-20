"""Number guide sections, generate contents and check local Markdown links."""
import argparse
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
GUIDES = [ROOT / name for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md")]
tracked = subprocess.check_output(
    ["git", "ls-files", "-z", "docs/*.md", "examples/*.md", "one-click-deploy/*.md"], cwd=ROOT, text=True
)
GUIDES.extend(ROOT / name for name in tracked.split("\0") if name)
START = "<!-- contents -->"
END = "<!-- /contents -->"
FENCE = re.compile(r"^```.*?^```[ \t]*$", re.MULTILINE | re.DOTALL)
NUMBER = re.compile(r"^\d+(?:\.\d+)*\.? ")


def slug(text):
    return re.sub(r"[^\w -]", "", text.lower()).strip().replace(" ", "-")


def render(path, source):
    # Fenced examples may include shell comments that resemble Markdown headings.
    text = re.sub(rf"{START}.*?{END}\n\n", "", source, flags=re.DOTALL)
    lines = text.splitlines()
    sections = []
    heading_count = 0
    counters = []
    fenced = False
    for i, line in enumerate(lines):
        if line.startswith("```"):
            fenced = not fenced
        heading = re.match(r"^(#{2,6}) (.+)$", line)
        if fenced or not heading:
            continue
        marks, title = heading.groups()
        depth = len(marks) - 1
        if depth > len(counters) + 1:
            raise ValueError(f"{path}:{i+1}: skipped heading level")
        counters = (counters + [0])[:depth]
        counters[-1] += 1
        number = ".".join(map(str, counters)) + ("." if depth == 1 else "")
        label = number + " " + NUMBER.sub("", title)
        lines[i] = marks + " " + label
        heading_count += 1
        if depth == 1:
            sections.append(f"[{label}](#{slug(label)})")
    if not sections or fenced:
        raise ValueError(f"{path}: missing sections or unclosed code fence")
    # Landing pages provide their own navigation. Still validate headings and links.
    if path in (ROOT / "README.md", ROOT / "docs/README.md"):
        return text
    # Short guides need no menu. Longer guides link only to main sections.
    if heading_count <= 6:
        return "\n".join(lines) + "\n"
    contents = "**Contents** &nbsp; " + " | ".join(sections)
    # Place navigation above diagrams and below the introduction.
    first = next(i for i, line in enumerate(lines)
                 if line.startswith(("## ", "![", "<a name=")))
    lines[first:first] = [START, contents, END, ""]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh headings and contents")
    args = parser.parse_args()
    errors = []
    for path in GUIDES:
        source = path.read_text(encoding="utf-8")
        updated = render(path, source)
        if updated != source:
            if args.write:
                path.write_text(updated, encoding="utf-8")
            else:
                errors.append(f"{path}: run python3 scripts/docs.py --write")
        body = FENCE.sub("", updated)
        ids = [slug(h) for h in re.findall(r"^#+ (.+)$", body, re.MULTILINE)]
        ids.extend(re.findall(r'<a name="([^"]+)">', body))
        if len(ids) != len(set(ids)):
            errors.append(f"{path}: duplicate anchor")
    if errors:
        sys.exit("\n".join(errors))
    print(f"Checked headings and contents of {len(GUIDES)} guides.")
    try:
        result = subprocess.run(["lychee", "--offline", "--include-fragments", "--no-progress", *GUIDES])
    except FileNotFoundError:
        sys.exit("Install lychee to check local Markdown links (see AGENTS.md).")
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
