#!/usr/bin/env python3
"""Tests for pins.py, nimble_deps.sh and pins_issue.sh. No network: lookups are faked, and
git, nimble and gh are stubs.

    python3 tests/packaging/pins_test.py
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import pins

REPO = pins.ROOT
A, B = "a" * 40, "b" * 40


class CopyOfTheRepo(unittest.TestCase):
    """Each test edits its own copy of what pins.py reads."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.addCleanup(setattr, pins, "ROOT", REPO)
        paths = set(pins.dockerfiles() + pins.compose_files() + pins.workflow_files()
                    + pins.files(r".*\.sh", r"requirements.*\.txt") + [pins.DEPENDABOT])
        for path in paths:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPO / path, self.root / path)
        pins.ROOT = self.root

    def edit(self, path, pattern, replacement):
        text, count = re.subn(pattern, replacement, pins.read(path), count=1, flags=re.M)
        self.assertEqual(count, 1, f"{path} has no {pattern}")
        pins.write(path, text)

    def fails(self, expected):
        problems = pins.check()
        self.assertTrue(any(expected in p for p in problems), f"no '{expected}' in {problems}")


class Check(CopyOfTheRepo):
    def test_the_repository_passes(self):
        self.assertEqual(pins.check(), [])

    def test_repeated_pins(self):
        cases = {
            "the Nim version": [
                (pins.SETUP_NIM, r'NIM_VERSION: ".*"', 'NIM_VERSION: "2.2.12"'),
                (pins.DISTRO, r'^nim_version=".*"', 'nim_version="2.2.12"'),
                (pins.DEPS, r'\[\{"version":"[^"]+"', '[{"version":"2.2.12"'),
                ("tests/fuzz/Dockerfile", r"nimlang/nim:[^@]+", "nimlang/nim:2.2.12"),
                (pins.SETUP_NIM, r"NIM_VERSION: .*", "GONE: 1")],
            "the Nim build": [(pins.DISTRO, r"^nim_build=.*", 'nim_build="other"')],
            "the vortex commit": [(pins.DEPS, rf"^(vortex \S+) {pins.SHA}", rf"\1 {A}")],
            **{f"the {name} commit": [(path, rf"^ARG {arg}=.*", f"ARG {arg}={A}")
                                      for path in pins.H3_IMAGES]
               for name, (arg, _, _) in pins.LIBRARIES.items()},
        }
        for name, edits in cases.items():
            for path, pattern, replacement in edits:
                with self.subTest(name=name, path=path):
                    before = pins.read(path)
                    self.edit(path, pattern, replacement)
                    self.fails(f"{name} differs")
                    pins.write(path, before)

    def test_single_places(self):
        ci, fuzz, compose = pins.CI, "tests/fuzz/Dockerfile", "tests/interop/servers/docker-compose.yml"
        checkout = rf"actions/checkout@{pins.SHA} # v\S+"
        for path, pattern, replacement, expected in [
            (ci, checkout, "actions/checkout@v7", "must be owner/repo@<commit>"),
            (ci, checkout, f"actions/checkout@{A}", "must be owner/repo@<commit>"),
            (ci, checkout, f"actions/checkout@{A} # v7.0.1", "is pinned to"),
            (ci, r"\n        with:\n          persist-credentials: false", "", "without persist-cred"),
            (ci, r"persist-credentials: false", "persist-credentials: true", "without persist-cred"),
            (ci, r"^permissions:\n  contents: read\n", "", "no top-level `permissions:`"),
            (fuzz, r"^FROM (\S+)@\S+", r"FROM \1", "must be name:tag@sha256"),
            (fuzz, r"^FROM (\S+@sha256:)\S+", r"FROM \g<1>" + "0" * 64, "elsewhere"),
            (fuzz, r"^WORKDIR", "COPY --from=caddy:2 /a /a\nWORKDIR", "name it as a stage"),
            (compose, r"image: nginx:\S+", "image: nginx:1.27", "must be name:tag@sha256"),
            (compose, r"image: caddy:\S+@", "image: caddy:2.9@", "elsewhere"),
            (fuzz, r"^RUN sh tests/packaging/nimble_deps.sh checksums",
             "RUN nimble install -y checksums", "nimble exits 0"),
            (fuzz, r"^WORKDIR", "RUN true \\\\\n && nimble -y install x\nWORKDIR", "nimble exits 0"),
            (fuzz, r"^WORKDIR", "RUN curl -fsSL https://x.test/setup | bash -\nWORKDIR", "into a shell"),
            (fuzz, r"^WORKDIR", "RUN curl https://x.test/setup \\\\\n  | sudo -E bash\nWORKDIR", "into a shell"),
            (fuzz, r"^WORKDIR", "RUN git clone --depth 1 https://x.test/y\nWORKDIR", "fetch a commit"),
            (fuzz, r"^WORKDIR", "RUN pip3 install h2\nWORKDIR", "without a locked"),
            (ci, r"run: sh tests/packaging/nimble_deps.sh checksums",
             "run: nimble install -y checksums", "nimble exits 0"),
            ("tests/bench/requirements.txt", r"\Z", "extra>=1\n", "not locked"),
            ("tests/bench/requirements.txt", r"\Z", "extra==1.0\n", "not locked"),
            (pins.DEPENDABOT, r"      - /tests/fuzz\n", "", "docker does not list /tests/fuzz"),
            (pins.DEPS, rf"^(zippy \S+) {pins.SHA}", r"\1 master", "zippy needs a version"),
        ]:
            with self.subTest(expected=expected, replacement=replacement):
                before = pins.read(path)
                self.edit(path, pattern, replacement)
                self.fails(expected)
                pins.write(path, before)


class Bump(CopyOfTheRepo):
    """A bump has to leave the tree consistent, wherever the pin is repeated."""

    def setUp(self):
        super().setUp()
        self.answers = {}
        for name, fake in {
            "run": self.run_command, "api": lambda path: self.answers[path],
            "fetch": lambda url, *_: ({}, self.answers[url]),
            "image_digest": lambda image, tag: "sha256:" + "1" * 64,
        }.items():
            self.addCleanup(setattr, pins, name, getattr(pins, name))
            setattr(pins, name, fake)

    def run_command(self, *command):
        self.assertEqual(command[:3], ("git", "ls-remote", "--tags"))
        return self.answers[command[3]]

    def tag(self, repository, *tags):
        self.answers[f"https://github.com/{repository}"] = "".join(
            f"{commit}\trefs/tags/{tag}\n" for tag, commit in tags)

    def bump(self, *arguments):
        self.assertEqual(pins.main(["bump", *arguments]), 0)
        self.assertEqual(pins.check(), [])

    def test_package(self):
        # Numeric order, annotated tags, and no pre-releases or injected refs.
        self.tag("status-im/nim-chronos", ("v4.9.0", A), ("v4.10.0", A), ("v4.10.0^{}", B),
                 ("v5.0.0-rc1", A), ("v9.0.0`x`", A))
        self.bump("chronos")
        self.assertEqual(pins.nim_packages()["chronos"][:2], ("4.10.0", B))

    def test_no_downgrade_unless_asked(self):
        self.tag("status-im/nim-chronos", ("v4.0.0", A))
        self.bump("chronos")
        self.assertNotEqual(pins.nim_packages()["chronos"][0], "4.0.0")
        self.bump("chronos", "4.0.0")
        self.assertEqual(pins.nim_packages()["chronos"][:2], ("4.0.0", A))
        with self.assertRaises(SystemExit):
            pins.main(["bump", "chronos", "7.7.7"])

    def test_vortex(self):
        url = f"https://raw.githubusercontent.com/cryo2010/nim-vortex/{A}/vortex.nimble"
        self.answers[url] = 'version       = "0.6.0"\n'
        self.bump("vortex", A)
        self.assertIn(f"ARG VORTEX_REF={A}", pins.read("tests/stress/Dockerfile.h3"))

    def test_library(self):
        old = re.search(r"OPENSSL_COMMIT=(\S+)", pins.read(pins.H3_IMAGES[0]))[1]
        self.tag("openssl/openssl", ("openssl-3.5.99", A), ("openssl-4.0.0", B))
        compare = f"repos/openssl/openssl/compare/{old}...{A}"
        self.answers[compare] = {"ahead_by": 0}      # the pin is already past that release
        self.bump("openssl")
        self.assertIn(old, pins.read(pins.H3_IMAGES[0]))
        self.answers[compare] = {"ahead_by": 3}
        self.bump("openssl")
        for path in pins.H3_IMAGES:
            self.assertIn(f"# openssl 3.5.99.\nARG OPENSSL_COMMIT={A}\n", pins.read(path))

    def test_nim(self):
        build = f"2030-01-01-version-2-2-{A}"
        self.tag("nim-lang/Nim", ("v2.2.98", A), ("v2.3.1", B), ("v2.4.0", B))   # no 2.4.0 build
        self.tag("nim-lang/nightlies", (build, B), ("latest-devel", B))
        names = ["linux_x64.tar.xz", "macosx_arm64.tar.xz", "windows_x64.zip"]
        digests = {f"nim-2.2.98-{name}": str(n) * 64 for n, name in enumerate(names, 2)}
        digests["nim-2.2.98.tar.xz"] = "5" * 64
        self.answers[f"repos/nim-lang/nightlies/releases/tags/{build}"] = {
            "assets": [{"name": n, "digest": f"sha256:{d}"} for n, d in digests.items()]}
        self.bump("nim")
        action = pins.read(pins.SETUP_NIM)
        for number, platform in enumerate(["linux_x64", "macosx_arm64", "windows_x64"], 2):
            self.assertRegex(action, rf'{platform}\S+"\n\s+sha256={str(number) * 64} ;;')
        self.assertIn(build, action)
        self.assertIn(f'nim_sha256="{"5" * 64}"', pins.read(pins.DISTRO))
        self.assertIn(f"nimlang/nim:2.2.98@sha256:{'1' * 64}", pins.read("tests/fuzz/Dockerfile"))

    def test_nim_image_and_actionlint_and_msys2(self):
        self.bump("nim-image")
        self.assertIn("1" * 64, pins.read("tests/fuzz/Dockerfile"))
        self.tag("rhysd/actionlint", ("v1.99.0", A))
        self.bump("actionlint")
        self.assertIn(f"rhysd/actionlint:1.99.0@sha256:{'1' * 64}", pins.read(pins.CI))
        self.answers[pins.MSYS2] = "".join(
            f'<a href="mingw-w64-x86_64-openssl-{v}-any.pkg.tar.zst">' for v in ("3.6.10-2", "4.1.0-1"))
        self.bump("msys2-openssl")
        self.assertIn("openssl-3.6.10-2-any", pins.read(pins.SETUP_WINDOWS))


class Scripts(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / "bin").mkdir()

    def stub(self, name, body):
        path = self.dir / "bin" / name
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)

    def script(self, *command, **env):
        return subprocess.run(
            command, capture_output=True, text=True, cwd=REPO,
            env={**os.environ, "PATH": f"{self.dir}/bin:{os.environ['PATH']}", **env})

    # --- nimble_deps.sh

    def install(self, nimble):
        self.stub("git", "exit 0")
        self.stub("nim", "exit 1")
        self.stub("nimble", nimble)
        return self.script("sh", pins.DEPS, "--dir", str(self.dir / "nimble"), "checksums")

    def package(self, version, commit):
        folder = f'{self.dir}/nimble/pkgs2/checksums-{version}-0123'
        return f"""mkdir -p {folder}; echo '"vcsRevision": "{commit}",' > {folder}/nimblemeta.json"""

    def test_a_nimble_that_installs_nothing_is_a_failure(self):
        result = self.install("echo 'Error: no'; exit 0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksums was not installed", result.stderr)

    def test_only_the_pinned_commit_and_version_will_do(self):
        version, commit, _ = pins.nim_packages()["checksums"]
        good = self.package(version, commit)
        self.assertEqual(self.install(good).returncode, 0)
        for bad in (self.package(version, A), self.package("9.9.9", commit),
                    f'{good}; {self.package("9.9.9", commit)}'):
            shutil.rmtree(self.dir / "nimble")
            result = self.install(bad)
            self.assertNotEqual(result.returncode, 0, bad)
            self.assertIn("was not installed", result.stderr)

    # --- pins_issue.sh

    def issue(self, report, existing):
        """The gh commands run for REPORT when ISSUE is what `gh issue list` answers."""
        log = self.dir / "log"
        log.write_text("")
        self.stub("gh", f'if [ "$2" = list ]; then cat "{self.dir}/issue"; '
                        f'else echo "$2 $3" >> "{log}"; printf %s "$5" > "{self.dir}/body"; fi')
        (self.dir / "issue").write_text(existing)
        (self.dir / "report").write_text(report)
        result = self.script("bash", "tests/packaging/pins_issue.sh", str(self.dir / "report"))
        self.assertEqual(result.returncode, 0, result.stderr)
        return log.read_text()

    def test_one_issue_and_no_repeats(self):
        self.assertEqual(self.issue("", ""), "")
        self.assertEqual(self.issue("| nim |\n", ""), "create --title\n")
        open_issue = {"number": 7, "state": "OPEN", "body": "old"}
        self.assertEqual(self.issue("| nim |\n", json.dumps(open_issue)), "edit 7\n")
        body = (self.dir / "body").read_text()
        for state in ("OPEN", "CLOSED"):   # a person's closing it lasts until the list changes
            same = json.dumps({"number": 7, "state": state, "body": body.replace("\n", "\r\n")})
            self.assertEqual(self.issue("| nim |\n", same), "")
        closed = json.dumps({"number": 7, "state": "CLOSED", "body": body})
        self.assertEqual(self.issue("| nimx |\n", closed), "create --title\n")
        self.assertEqual(self.issue("", json.dumps(open_issue)), "close 7\n")
        self.assertEqual(self.issue("", closed), "")


if __name__ == "__main__":
    unittest.main()
