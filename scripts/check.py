"""Check printable characters and Wasm bundle hygiene/freshness."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import unicodedata

WEB_DIST_DIR = Path("webapp/myctx-web/dist")
WEB_STYLES_DIR = Path("webapp/myctx-web/styles")
WEB_STYLE_PARTIAL_RE = re.compile(r"^[0-9]{2}-[a-z0-9-]+\.css$")
WEB_MANIFEST_NAME = "build-manifest.json"
WEB_REQUIRED_OUTPUTS = (
    "index.html",
    "myctx-web.js",
    "myctx-web_bg.wasm",
    "style.css",
)
WEB_INPUT_CRATES = (
    Path("domain/myctx-types"),
    Path("domain/myctx-wire"),
    Path("webapp/myctx-text"),
    Path("webapp/myctx-http-client"),
    Path("webapp/myctx-ui"),
    Path("webapp/myctx-web"),
)
WEB_EXTRA_FILES = (
    Path("webapp/myctx-web/Trunk.toml"),
    Path("webapp/myctx-web/index.html"),
)
WEB_INTERNAL_LIB_CRATES = (
    Path("webapp/myctx-ui"),
    Path("webapp/myctx-http-client"),
    Path("webapp/myctx-text"),
)
DYNAMIC_CSS_CLASS_PREFIXES = ("toc-level-",)
FORBIDDEN_PATH_RE = re.compile(
    rb"(?i)(/private/Users/|/Users/|/home/|[A-Z]:\\Users\\|[A-Z]:/Users/|\\Users\\)"
)


def check_characters(path, text, errors):
    for lineno, line in enumerate(text.splitlines(), 1):
        for col, ch in enumerate(line, 1):
            code = ord(ch)
            if ch in "\r\t" or 0x20 <= code <= 0x7E or unicodedata.category(ch).startswith("L"):
                continue
            errors.append(
                f"{path}:{lineno}:{col}: U+{code:04X} ({unicodedata.name(ch, 'UNKNOWN')})"
            )


def check_sources():
    errors = []
    for path in subprocess.check_output(["git", "ls-files", "-z"], text=True).split("\0"):
        if not path or not Path(path).exists() or path.endswith((".png", ".ico", ".lock", ".wasm")):
            continue
        if "/dist/" in path:
            continue
        text = Path(path).read_text(encoding="utf-8")
        check_characters(path, text, errors)
    return errors


def check_dist_hygiene(dist_dir=WEB_DIST_DIR):
    dist_path = Path(dist_dir)
    errors = []
    if not dist_path.is_dir():
        return [f"{dist_path}: directory is missing"]
    for name in WEB_REQUIRED_OUTPUTS:
        if not (dist_path / name).is_file():
            errors.append(f"{dist_path / name}: required WebAssembly bundle artifact is missing")
    wasm_path = dist_path / "myctx-web_bg.wasm"
    if wasm_path.is_file():
        wasm_bytes = wasm_path.read_bytes()
        if not wasm_bytes.startswith(b"\0asm"):
            errors.append(f"{wasm_path}: invalid WebAssembly magic header")
    expected_files = set(WEB_REQUIRED_OUTPUTS) | {WEB_MANIFEST_NAME}
    for file_path in sorted(p for p in dist_path.rglob("*") if p.is_file()):
        rel = file_path.relative_to(dist_path).as_posix()
        if rel not in expected_files:
            errors.append(f"{file_path}: unexpected extra file in WebAssembly dist directory")
        data = file_path.read_bytes()
        match = FORBIDDEN_PATH_RE.search(data)
        if match:
            prefix = match.group(0).decode("ascii", errors="replace")
            errors.append(
                f"{file_path}: contains personal filesystem prefix {prefix!r} at byte offset {match.start()}"
            )
    return errors


def _sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _web_lockfile_closure(lock_path):
    lock = tomllib.loads(Path(lock_path).read_text(encoding="utf-8"))
    packages = lock.get("package", [])
    by_name = {}
    by_name_ver = {}
    for pkg in packages:
        by_name.setdefault(pkg["name"], []).append(pkg)
        by_name_ver[(pkg["name"], pkg["version"])] = pkg

    visited = {}
    queue = list(by_name.get("myctx-web", []))
    while queue:
        pkg = queue.pop()
        key = (pkg["name"], pkg["version"], pkg.get("source", ""))
        if key in visited:
            continue
        visited[key] = pkg.get("checksum", "")
        for dep in pkg.get("dependencies", []):
            parts = dep.split()
            if len(parts) >= 2 and (parts[0], parts[1]) in by_name_ver:
                queue.append(by_name_ver[(parts[0], parts[1])])
            else:
                queue.extend(by_name.get(parts[0], []))

    return [
        {"name": name, "version": version, "source": source, "checksum": checksum}
        for (name, version, source), checksum in sorted(visited.items())
    ]


def compute_web_inputs_sha256(root=Path(".")):
    root_path = Path(root)
    hasher = hashlib.sha256()

    def feed(label, payload_bytes):
        hasher.update(label.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(str(len(payload_bytes)).encode("ascii"))
        hasher.update(b"\0")
        hasher.update(payload_bytes)
        hasher.update(b"\0")

    root_toml = tomllib.loads((root_path / "Cargo.toml").read_text(encoding="utf-8"))
    for label, section in (
        ("profile:release", root_toml.get("profile", {}).get("release", {})),
        ("profile:web-release", root_toml.get("profile", {}).get("web-release", {})),
        ("workspace:package", root_toml.get("workspace", {}).get("package", {})),
        ("workspace:dependencies", root_toml.get("workspace", {}).get("dependencies", {})),
    ):
        feed(label, json.dumps(section, sort_keys=True).encode("utf-8"))

    closure = _web_lockfile_closure(root_path / "Cargo.lock")
    feed("lock:myctx-web", json.dumps(closure, sort_keys=True).encode("utf-8"))

    input_files = set()
    for crate_dir in WEB_INPUT_CRATES:
        manifest = root_path / crate_dir / "Cargo.toml"
        if manifest.is_file():
            input_files.add(manifest)
        src_dir = root_path / crate_dir / "src"
        if src_dir.is_dir():
            for path in src_dir.rglob("*"):
                if path.is_file() and path.name != ".DS_Store":
                    input_files.add(path)
    for extra in WEB_EXTRA_FILES:
        extra_path = root_path / extra
        if extra_path.is_file():
            input_files.add(extra_path)
    styles_dir = root_path / WEB_STYLES_DIR
    if styles_dir.is_dir():
        for path in styles_dir.rglob("*"):
            if path.is_file() and path.name != ".DS_Store":
                input_files.add(path)

    for file_path in sorted(input_files, key=lambda p: p.relative_to(root_path).as_posix()):
        rel = file_path.relative_to(root_path).as_posix()
        feed(f"file:{rel}", file_path.read_bytes())

    return hasher.hexdigest()


def build_web_manifest(root=Path("."), dist_dir=WEB_DIST_DIR):
    root_path = Path(root)
    dist_path = root_path / dist_dir if not Path(dist_dir).is_absolute() else Path(dist_dir)
    outputs = {
        name: _sha256_file(dist_path / name)
        for name in WEB_REQUIRED_OUTPUTS
    }
    return {
        "schema_version": 1,
        "inputs_sha256": compute_web_inputs_sha256(root_path),
        "outputs": outputs,
    }


def web_style_partials(root=Path(".")):
    """Return ordered CSS partial paths under webapp/myctx-web/styles/ and any layout errors."""
    root_path = Path(root)
    styles_dir = root_path / WEB_STYLES_DIR
    if not styles_dir.is_dir():
        return [], [f"{WEB_STYLES_DIR}: missing styles directory"]
    partials = []
    errors = []
    for path in sorted(p for p in styles_dir.rglob("*") if p.is_file() and p.name != ".DS_Store"):
        rel = path.relative_to(styles_dir)
        if len(rel.parts) != 1 or not WEB_STYLE_PARTIAL_RE.match(rel.name):
            errors.append(
                f"{path.relative_to(root_path).as_posix()}: unexpected stylesheet path (expected NN-name.css directly under {WEB_STYLES_DIR})"
            )
            continue
        partials.append(path)
    if not partials:
        errors.append(f"{WEB_STYLES_DIR}: no ordered CSS partials found")
    return partials, errors


def check_web_manifest(root=Path("."), dist_dir=WEB_DIST_DIR):
    root_path = Path(root)
    dist_path = root_path / dist_dir if not Path(dist_dir).is_absolute() else Path(dist_dir)
    errors = check_dist_hygiene(dist_path)
    if errors:
        return errors

    partials, style_errors = web_style_partials(root_path)
    if style_errors:
        errors.extend(style_errors)
    else:
        expected_css = b"".join(path.read_bytes() for path in partials)
        if (dist_path / "style.css").read_bytes() != expected_css:
            errors.append(
                f"{dist_path / 'style.css'}: out of sync with {WEB_STYLES_DIR}; rebuild with ./scripts/build-web.sh"
            )

    manifest_path = dist_path / WEB_MANIFEST_NAME
    if not manifest_path.is_file():
        errors.append(
            f"{manifest_path}: missing WebAssembly build manifest; rebuild with ./scripts/build-web.sh"
        )
        return errors

    try:
        recorded = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"{manifest_path}: invalid JSON ({exc})"]
    if not isinstance(recorded, dict):
        return [f"{manifest_path}: expected a JSON object"]

    expected = build_web_manifest(root_path, dist_path)
    if recorded.get("schema_version") != expected["schema_version"]:
        errors.append(
            f"{manifest_path}: unsupported schema_version; rebuild with ./scripts/build-web.sh"
        )
    if set(recorded.keys()) != set(expected.keys()):
        errors.append(
            f"{manifest_path}: unexpected keys in WebAssembly build manifest; rebuild with ./scripts/build-web.sh"
        )
    if recorded.get("inputs_sha256") != expected["inputs_sha256"]:
        errors.append(
            f"{manifest_path}: committed WebAssembly bundle is stale relative to webapp/domain inputs; rebuild with ./scripts/build-web.sh"
        )
    if recorded.get("outputs") != expected["outputs"]:
        errors.append(
            f"{manifest_path}: committed WebAssembly outputs do not match manifest checksums; rebuild with ./scripts/build-web.sh"
        )
    return errors


def check_wasm_bindgen_pins(root=Path(".")):
    root_path = Path(root)
    lock = tomllib.loads((root_path / "Cargo.lock").read_text(encoding="utf-8"))
    versions = sorted(
        {
            pkg["version"]
            for pkg in lock.get("package", [])
            if pkg.get("name") == "wasm-bindgen"
        }
    )
    if len(versions) != 1:
        return [f"Cargo.lock: expected exactly one wasm-bindgen version, found {versions}"]
    locked = versions[0]
    errors = []
    dockerfile = root_path / "examples/integrations/docker/Dockerfile"
    match = re.search(
        r"^ARG WASM_BINDGEN_VERSION=([^\s]+)$",
        dockerfile.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    if not match or match.group(1) != locked:
        found = match.group(1) if match else "missing"
        errors.append(
            f"{dockerfile}: WASM_BINDGEN_VERSION={found} does not match Cargo.lock wasm-bindgen {locked}"
        )
    ci_yml = root_path / ".github/workflows/ci.yml"
    ci_versions = set(
        re.findall(r"wasm-bindgen/releases/download/([0-9]+\.[0-9]+\.[0-9]+)/", ci_yml.read_text(encoding="utf-8"))
    )
    if ci_versions != {locked}:
        errors.append(
            f"{ci_yml}: wasm-bindgen CLI pin {sorted(ci_versions)} does not match Cargo.lock wasm-bindgen {locked}"
        )
    return errors


def check_web_css(root=Path(".")):
    """Fail if webapp/myctx-web/styles/*.css defines unused CSS variables or dead class selectors."""
    root_path = Path(root)
    partials, style_errors = web_style_partials(root_path)
    if style_errors:
        return style_errors

    partial_texts = [
        (
            path.relative_to(root_path).as_posix(),
            re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S),
        )
        for path in partials
    ]
    combined_css = "\n".join(text for _, text in partial_texts)
    partial_set = set(partials)

    corpus_tokens = set()
    for base in ("webapp", "server"):
        base_dir = root_path / base
        if not base_dir.is_dir():
            continue
        for file_path in base_dir.rglob("*"):
            if not file_path.is_file() or "dist" in file_path.parts or file_path in partial_set:
                continue
            if file_path.suffix not in (".rs", ".html", ".js", ".mjs", ".ts", ".svg"):
                continue
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            corpus_tokens.update(re.findall(r"[A-Za-z_-][A-Za-z0-9_-]*", text))

    var_owners = {}
    class_owners = {}
    for rel, css_no_comments in partial_texts:
        for var_name in re.findall(r"(--[A-Za-z0-9_-]+)\s*:", css_no_comments):
            var_owners.setdefault(var_name, rel)

        buf = []
        quote = None
        escaped = False
        for ch in css_no_comments:
            if quote is not None:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
                buf.append(ch)
                continue
            if ch in ('"', "'"):
                quote = ch
                buf.append(ch)
            elif ch == "{":
                selector = "".join(buf).strip()
                buf = []
                if not selector.startswith("@"):
                    selector_no_attrs = re.sub(r"\[[^\]]*\]", "", selector)
                    for match in re.finditer(r"\.([A-Za-z_-][A-Za-z0-9_-]*)", selector_no_attrs):
                        class_owners.setdefault(match.group(1), rel)
            elif ch in ("}", ";"):
                buf = []
            else:
                buf.append(ch)

    errors = []
    for var_name in sorted(var_owners):
        if (
            not re.search(rf"var\(\s*{re.escape(var_name)}\s*[,)]", combined_css)
            and var_name not in corpus_tokens
        ):
            errors.append(f"{var_owners[var_name]}: unused CSS custom property {var_name}")

    for cls in sorted(class_owners):
        if any(cls.startswith(prefix) for prefix in DYNAMIC_CSS_CLASS_PREFIXES):
            continue
        if cls not in corpus_tokens:
            errors.append(f"{class_owners[cls]}: dead CSS class selector .{cls}")
    return errors


def _strip_rust_comments(rust_source):
    text = re.sub(r"/\*.*?\*/", "", rust_source, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _strip_inline_test_modules(rust_source):
    """Strip inline `#[cfg(test)] mod <name> { ... }` blocks while preserving out-of-line `mod tests;`."""
    pattern = re.compile(
        r"^\s*#\[cfg\(test\)\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{",
        re.M,
    )
    out = []
    pos = 0
    while True:
        match = pattern.search(rust_source, pos)
        if not match:
            out.append(rust_source[pos:])
            break
        out.append(rust_source[pos : match.start()])
        depth = 1
        idx = match.end()
        n = len(rust_source)
        while idx < n and depth > 0:
            ch = rust_source[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        pos = idx
    return "".join(out)


def _split_top_level(text, sep=","):
    parts = []
    cur = []
    braces = parens = brackets = 0
    for ch in text:
        if ch == "{":
            braces += 1
        elif ch == "}":
            braces = max(0, braces - 1)
        elif ch == "(":
            parens += 1
        elif ch == ")":
            parens = max(0, parens - 1)
        elif ch == "[":
            brackets += 1
        elif ch == "]":
            brackets = max(0, brackets - 1)
        if ch == sep and braces == 0 and parens == 0 and brackets == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def _parse_use_symbols(clause):
    clean = _strip_rust_comments(clause).strip()
    if not clean:
        return []
    brace_start = clean.find("{")
    if brace_start != -1:
        brace_end = clean.rfind("}")
        if brace_end > brace_start:
            inner = clean[brace_start + 1 : brace_end]
            symbols = []
            for item in _split_top_level(inner, ","):
                symbols.extend(_parse_use_symbols(item))
            return symbols
    leaf = clean.split("::")[-1].strip()
    if " as " in leaf:
        leaf = leaf.split(" as ", 1)[1].strip()
    if leaf in ("", "*", "self", "_"):
        return []
    return [leaf]


def _extract_pub_enum_variants(prod_text):
    results = []
    enum_re = re.compile(r"pub\s+enum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
    pos = 0
    n = len(prod_text)
    while True:
        match = enum_re.search(prod_text, pos)
        if not match:
            break
        enum_name = match.group(1)
        idx = match.end()
        depth = 1
        while idx < n and depth > 0:
            ch = prod_text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        body = _strip_rust_comments(prod_text[match.end() : idx - 1])
        body = re.sub(r"#\[[^\]]*\]", "", body)
        for entry in _split_top_level(body, ","):
            vm = re.match(r"^\s*([A-Z][A-Za-z0-9_]*)\b", entry)
            if vm:
                results.append((enum_name, vm.group(1)))
        pos = idx
    return results


def check_webapp_dead_exports(root=Path(".")):
    """Catch unused pub re-exports, dead pub fns, and dead UI enum variants in internal webapp libs."""
    root_path = Path(root)
    all_rs = []
    for base in ("webapp", "server"):
        base_dir = root_path / base
        if base_dir.is_dir():
            all_rs.extend(
                p for p in base_dir.rglob("*.rs") if "dist" not in p.parts
            )

    file_tokens = {
        p: set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", p.read_text(encoding="utf-8")))
        for p in all_rs
    }
    errors = []

    for crate_rel in WEB_INTERNAL_LIB_CRATES:
        src_dir = root_path / crate_rel / "src"
        if not src_dir.is_dir():
            continue
        own_files = sorted(src_dir.rglob("*.rs"))
        own_set = set(own_files)
        ext_tokens = set()
        for p, toks in file_tokens.items():
            if p not in own_set:
                ext_tokens.update(toks)

        own_prod = {
            p: _strip_inline_test_modules(p.read_text(encoding="utf-8"))
            for p in own_files
        }

        lib_path = src_dir / "lib.rs"
        if lib_path in own_prod:
            lib_rel = f"{crate_rel.as_posix()}/src/lib.rs"
            for match in re.finditer(r"^\s*pub\s+use\s+([^;]+);", own_prod[lib_path], re.M):
                for sym in _parse_use_symbols(match.group(1)):
                    if sym not in ext_tokens:
                        errors.append(f"{lib_rel}: unused pub re-export `{sym}`")

        for file_path, prod_text in own_prod.items():
            rel = file_path.relative_to(root_path).as_posix()
            other_own_prod = "\n".join(
                txt for other, txt in own_prod.items() if other != file_path
            )
            for match in re.finditer(
                r"^\s*pub\s+(?:const\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)",
                prod_text,
                re.M,
            ):
                fn_name = match.group(1)
                if fn_name in ("default", "fmt", "from", "into", "into_future", "drop", "new"):
                    continue
                if fn_name in ext_tokens:
                    continue
                if len(re.findall(rf"\b{re.escape(fn_name)}\b", prod_text)) > 1:
                    continue
                if re.search(rf"\b{re.escape(fn_name)}\b", other_own_prod):
                    continue
                errors.append(f"{rel}: dead pub fn `{fn_name}` (unused in production code)")

        if crate_rel == Path("webapp/myctx-ui"):
            all_own_prod = "\n".join(own_prod.values())
            for file_path, prod_text in own_prod.items():
                rel = file_path.relative_to(root_path).as_posix()
                for enum_name, variant in _extract_pub_enum_variants(prod_text):
                    if (
                        variant not in ext_tokens
                        and len(re.findall(rf"\b{re.escape(variant)}\b", all_own_prod)) <= 1
                    ):
                        errors.append(
                            f"{rel}: dead pub enum variant `{enum_name}::{variant}`"
                        )
    return errors


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "--dist-hygiene" and len(args) <= 2:
        target = Path(args[1]) if len(args) == 2 else WEB_DIST_DIR
        errors = check_dist_hygiene(target)
        ok_msg = f"WebAssembly dist hygiene OK ({target})."
    elif args == ["--write-web-manifest"]:
        errors = check_dist_hygiene(WEB_DIST_DIR)
        if not errors:
            manifest = build_web_manifest(Path("."), WEB_DIST_DIR)
            (WEB_DIST_DIR / WEB_MANIFEST_NAME).write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            errors = check_web_manifest(Path("."), WEB_DIST_DIR)
        ok_msg = f"Wrote {WEB_DIST_DIR / WEB_MANIFEST_NAME}."
    elif not args:
        errors = (
            check_sources()
            + check_web_manifest(Path("."), WEB_DIST_DIR)
            + check_wasm_bindgen_pins(Path("."))
            + check_web_css(Path("."))
            + check_webapp_dead_exports(Path("."))
        )
        ok_msg = "Printable characters, WebAssembly bundle, tool pin, CSS, and webapp export checks OK."
    else:
        sys.exit(
            "Usage: python3 scripts/check.py [--dist-hygiene [DIR] | --write-web-manifest]"
        )
    if errors:
        sys.exit("\n".join(errors[:100]))
    print(ok_msg)
