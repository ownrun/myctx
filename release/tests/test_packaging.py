import gzip
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class Packaging(unittest.TestCase):
    def test_one_build_per_platform(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "server.json").write_text('{"name":"com.example/myctx"}')
            docker = root / "docker"
            docker.write_text("""#!/usr/bin/env bash
set -eu
test "$1 $2" = "buildx build"
test "$3" = "--platform"
[[ "$*" == *"io.modelcontextprotocol.server.name=com.example/myctx"* ]]
echo "$4" >> builds
echo "$4"
""")
            docker.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}:" + os.environ["PATH"],
                       GITHUB_SHA="revision", GITHUB_REPOSITORY="example/myctx")
            for arch in ("amd64", "arm64"):
                subprocess.run(["bash", ROOT / "release/docker/package.sh", arch, "test"], cwd=root,
                               env=env, check=True)
                archive = root / "dist" / f"myctx-image-linux-{arch}.tar.gz"
                self.assertEqual(gzip.decompress(archive.read_bytes()).strip(), f"linux/{arch}".encode())
            self.assertEqual((root / "builds").read_text().splitlines(), ["linux/amd64", "linux/arm64"])

    def test_both_archives_scanned_even_after_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dist").mkdir()
            for arch in ("amd64", "arm64"):
                (root / "dist" / f"myctx-image-linux-{arch}.tar.gz").write_bytes(gzip.compress(arch.encode()))
            grype = root / "grype"
            grype.write_text("""#!/usr/bin/env bash
set -eu
arch=$(cat "${1#docker-archive:}")
echo "$arch" >> scanned
test "$arch" != amd64
""")
            grype.chmod(0o755)
            result = subprocess.run(["bash", ROOT / "release/docker/scan.sh"], cwd=root,
                                    env=dict(os.environ, GRYPE=str(grype)), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "scanned").read_text().splitlines(), ["amd64", "arm64"])

    def test_registry_retry_never_replaces_a_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            docker = root / "docker"
            docker.write_text("""#!/usr/bin/env bash
set -eu
test "$1 $2" = 'buildx imagetools'
case "$3" in
  inspect)
    if [[ -e current ]]; then
      jq -n --arg digest "$(cat current)" '{digest: $digest}'
    else
      echo "$ERROR" >&2
      exit 1
    fi ;;
  create)
    test "$4" = '--tag'
    test "$6" = "$IMAGE@$DIGEST"
    echo "$5" >> writes
    echo "$DIGEST" > current ;;
  *) exit 1 ;;
esac
""")
            docker.chmod(0o755)

            def promote(tag, digest="first", error="manifest unknown"):
                env = dict(os.environ, PATH=f"{root}:" + os.environ["PATH"],
                           IMAGE="registry.example/myctx", DIGEST=digest, ERROR=error)
                return subprocess.run(["bash", ROOT / "release/docker/promote.sh", tag],
                                      cwd=root, env=env, capture_output=True).returncode

            self.assertNotEqual(promote("v1", error="service unavailable"), 0)
            self.assertEqual(promote("v1"), 0)
            self.assertEqual(promote("v1"), 0)
            self.assertNotEqual(promote("v1", "other"), 0)
            self.assertEqual(promote("latest", "other"), 0)
            self.assertEqual((root / "writes").read_text().splitlines(),
                             ["registry.example/myctx:v1", "registry.example/myctx:latest"])
