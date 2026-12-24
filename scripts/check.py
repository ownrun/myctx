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
WEB_STYLE_SRC = Path("webapp/myctx-web/style.css")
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
    Path("webapp/myctx-web/style.css"),
)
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


def check_web_manifest(root=Path("."), dist_dir=WEB_DIST_DIR):
    root_path = Path(root)
    dist_path = root_path / dist_dir if not Path(dist_dir).is_absolute() else Path(dist_dir)
    errors = check_dist_hygiene(dist_path)
    if errors:
        return errors

    style_src = root_path / WEB_STYLE_SRC
    if not style_src.is_file():
        errors.append(f"{style_src}: missing source stylesheet")
    elif (dist_path / "style.css").read_bytes() != style_src.read_bytes():
        errors.append(
            f"{dist_path / 'style.css'}: out of sync with {WEB_STYLE_SRC}; rebuild with ./scripts/build-web.sh"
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
        )
        ok_msg = "Printable characters, WebAssembly bundle, and tool pin checks OK."
    else:
        sys.exit(
            "Usage: python3 scripts/check.py [--dist-hygiene [DIR] | --write-web-manifest]"
        )
    if errors:
        sys.exit("\n".join(errors[:100]))
    print(ok_msg)
