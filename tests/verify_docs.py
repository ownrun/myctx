"""Number guide sections, generate contents and check local Markdown links."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
GUIDES = [ROOT / name for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md")]
tracked = subprocess.check_output(
    ["git", "ls-files", "-z", "docs/*.md", "examples/*.md"], cwd=ROOT, text=True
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
    rows = []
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
        link = f"[{label}](#{slug(label)})"
        if depth == 1:
            rows.append([link])
        else:
            rows[-1].append(link)
    if not rows or fenced:
        raise ValueError(f"{path}: missing sections or unclosed code fence")
    # The project landing page uses plain headings without a contents menu.
    # Still check its structure above and its links and anchors in main().
    if path == ROOT / "README.md":
        return text
    if all(len(row) == 1 for row in rows):
        contents = "**Contents** &nbsp; " + " | ".join(row[0] for row in rows)
    elif sum(len(row) > 1 for row in rows) < len(rows) / 2:
        items = ["**Contents**", ""]
        for section, *topics in rows:
            items.append("- " + section)
            items.extend("  - " + topic for topic in topics)
        contents = "\n".join(items)
    else:
        table = ["| Contents | Jump to |", "| --- | --- |"]
        for section, *topics in rows:
            table.append(f"| {section} | {' &middot; '.join(topics)} |")
        contents = "\n".join(table)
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
    documents = {}
    for path in GUIDES:
        source = path.read_text(encoding="utf-8")
        updated = render(path, source)
        if updated != source:
            if args.write:
                path.write_text(updated, encoding="utf-8")
            else:
                errors.append(f"{path}: run python3 tests/verify_docs.py --write")
        documents[path] = FENCE.sub("", updated)
    anchors = {}
    for path, body in documents.items():
        ids = [slug(h) for h in re.findall(r"^#+ (.+)$", body, re.MULTILINE)]
        ids.extend(re.findall(r'<a name="([^"]+)">', body))
        if len(ids) != len(set(ids)):
            errors.append(f"{path}: duplicate anchor")
        anchors[path] = set(ids)
    checked = 0
    for path, body in documents.items():
        for link in re.findall(r"\]\(([^)\s]+)\)", body):
            if link.startswith(("https:", "http:", "mailto:")):
                continue
            filename, _, fragment = unquote(link).partition("#")
            target = (path.parent / filename).resolve() if filename else path
            checked += 1
            if not target.exists() or (target in anchors and fragment and fragment not in anchors[target]):
                errors.append(f"{path.relative_to(ROOT)}: broken link {link}")
    print(f"Checked {len(documents)} guides and {checked} local links.")
    if errors:
        sys.exit("\n".join(errors))


if __name__ == "__main__":
    main()
