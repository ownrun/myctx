"""Check printable characters, tool pins, CSS/export hygiene, and built Wasm dist hygiene."""
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import unicodedata

WEB_DIST_DIR = Path("webapp/myctx-web/dist")
WEB_STYLES_DIR = Path("webapp/myctx-web/styles")
WEB_STYLE_PARTIAL_RE = re.compile(r"^[0-9]{2}-[a-z0-9-]+\.css$")
WEB_REQUIRED_OUTPUTS = (
    "index.html",
    "myctx-web.js",
    "myctx-web_bg.wasm",
    "style.css",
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


def check_dist_hygiene(dist_dir=WEB_DIST_DIR, root=Path(".")):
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
    expected_files = set(WEB_REQUIRED_OUTPUTS)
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
    partials, style_errors = web_style_partials(root)
    if style_errors:
        errors.extend(style_errors)
    elif (dist_path / "style.css").is_file():
        expected_css = b"".join(path.read_bytes() for path in partials)
        if (dist_path / "style.css").read_bytes() != expected_css:
            errors.append(
                f"{dist_path / 'style.css'}: out of sync with {WEB_STYLES_DIR}; rebuild with ./scripts/build-web.sh"
            )
    return errors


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
    dockerfile_text = dockerfile.read_text(encoding="utf-8")
    match = re.search(
        r"^ARG WASM_BINDGEN_VERSION=([^\s]+)$",
        dockerfile_text,
        re.MULTILINE,
    )
    if not match or match.group(1) != locked:
        found = match.group(1) if match else "missing"
        errors.append(
            f"{dockerfile}: WASM_BINDGEN_VERSION={found} does not match Cargo.lock wasm-bindgen {locked}"
        )
    build_action = root_path / ".github/actions/build-web/action.yml"
    action_text = build_action.read_text(encoding="utf-8")
    action_versions = set(
        re.findall(
            r"wasm-bindgen/releases/download/([0-9]+\.[0-9]+\.[0-9]+)/",
            action_text,
        )
    )
    if action_versions != {locked}:
        errors.append(
            f"{build_action}: wasm-bindgen CLI pin {sorted(action_versions)} does not match Cargo.lock wasm-bindgen {locked}"
        )
    # Keep Trunk, Binaryen, and amd64 tool SHA-256 pins synchronized between Dockerfile and build-web action.
    for arg_name, action_re in (
        ("TRUNK_VERSION", r"trunk/releases/download/v([0-9]+\.[0-9]+\.[0-9]+)/"),
        ("BINARYEN_VERSION", r"binaryen/releases/download/version_([0-9]+)/"),
    ):
        docker_val = re.search(rf"^ARG {arg_name}=([^\s]+)$", dockerfile_text, re.MULTILINE)
        action_vals = set(re.findall(action_re, action_text))
        if not docker_val or action_vals != {docker_val.group(1)}:
            found_docker = docker_val.group(1) if docker_val else "missing"
            errors.append(
                f"{build_action}: {arg_name} {sorted(action_vals)} does not match {dockerfile} ({found_docker})"
            )
    amd64_block = re.search(r"amd64\)(.*?);;", dockerfile_text, re.S)
    if amd64_block:
        for sha_var in ("TRUNK_SHA256", "WBG_SHA256", "BINARYEN_SHA256"):
            sha_match = re.search(rf'{sha_var}="([0-9a-f]{{64}})"', amd64_block.group(1))
            if not sha_match:
                errors.append(f"{dockerfile}: missing amd64 {sha_var}")
            elif sha_match.group(1) not in action_text:
                errors.append(
                    f"{build_action}: missing amd64 {sha_var} ({sha_match.group(1)}) from {dockerfile}"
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
    scan_roots = (
        root_path / "webapp" / "myctx-web" / "src",
        root_path / "webapp" / "myctx-web" / "index.html",
        root_path / "webapp" / "myctx-ui" / "src",
        root_path / "webapp" / "myctx-text" / "src",
        root_path / "server" / "myctx-http" / "src" / "routes" / "assets.rs",
    )
    for target in scan_roots:
        files = [target] if target.is_file() else (list(target.rglob("*")) if target.is_dir() else [])
        for file_path in files:
            if not file_path.is_file() or "dist" in file_path.parts or file_path in partial_set:
                continue
            if file_path.suffix not in (".rs", ".html", ".js", ".mjs", ".ts", ".svg"):
                continue
            if file_path.name == "tests.rs":
                continue
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            if file_path.suffix == ".rs":
                text = _strip_rust_comments(_strip_inline_test_modules(text))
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

    # Verify dark-mode custom property parity between explicit data-theme="dark" and prefers-color-scheme.
    tokens_path = root_path / "webapp" / "myctx-web" / "styles" / "00-tokens.css"
    if tokens_path.is_file():
        tokens_css = re.sub(r"/\*.*?\*/", "", tokens_path.read_text(encoding="utf-8"), flags=re.S)
        dark_explicit = re.search(r':root\[data-theme="dark"\]\s*\{([^}]*)\}', tokens_css)
        dark_media = re.search(
            r'@media\s*\(\s*prefers-color-scheme:\s*dark\s*\)\s*\{\s*:root:not\(\[data-theme="light"\]\)\s*\{([^}]*)\}',
            tokens_css,
        )
        if dark_explicit and dark_media:
            exp_props = dict(re.findall(r"(--[A-Za-z0-9_-]+)\s*:\s*([^;]+);", dark_explicit.group(1)))
            med_props = dict(re.findall(r"(--[A-Za-z0-9_-]+)\s*:\s*([^;]+);", dark_media.group(1)))
            for prop in sorted(set(exp_props) | set(med_props)):
                if exp_props.get(prop, "").strip() != med_props.get(prop, "").strip():
                    errors.append(
                        f"webapp/myctx-web/styles/00-tokens.css: dark-mode token {prop} differs between data-theme=\"dark\" and prefers-color-scheme"
                    )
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
    n = len(rust_source)
    while True:
        match = pattern.search(rust_source, pos)
        if not match:
            out.append(rust_source[pos:])
            break
        out.append(rust_source[pos : match.start()])
        depth = 1
        idx = match.end()
        while idx < n and depth > 0:
            ch = rust_source[idx]
            nxt = rust_source[idx + 1] if idx + 1 < n else ""
            if ch == "/" and nxt == "/":
                nl = rust_source.find("\n", idx + 2)
                idx = n if nl == -1 else nl + 1
                continue
            if ch == "/" and nxt == "*":
                end = rust_source.find("*/", idx + 2)
                idx = n if end == -1 else end + 2
                continue
            if ch == '"':
                idx += 1
                while idx < n:
                    if rust_source[idx] == "\\":
                        idx += 2
                        continue
                    if rust_source[idx] == '"':
                        idx += 1
                        break
                    idx += 1
                continue
            if ch == "'" and idx + 2 < n:
                if rust_source[idx + 1] == "\\" and idx + 3 < n and rust_source[idx + 3] == "'":
                    idx += 4
                    continue
                if rust_source[idx + 1] != "'" and rust_source[idx + 2] == "'":
                    idx += 3
                    continue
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
        errors = check_dist_hygiene(target, Path("."))
        ok_msg = f"WebAssembly dist hygiene OK ({target})."
    elif not args:
        errors = (
            check_sources()
            + check_wasm_bindgen_pins(Path("."))
            + check_web_css(Path("."))
            + check_webapp_dead_exports(Path("."))
        )
        ok_msg = "Printable characters, tool pin, CSS, and webapp export checks OK."
    else:
        sys.exit("Usage: python3 scripts/check.py [--dist-hygiene [DIR]]")
    if errors:
        sys.exit("\n".join(errors[:100]))
    print(ok_msg)
