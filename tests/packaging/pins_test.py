#!/usr/bin/env python3
"""Tests for pins.py, nimble_deps.sh, installed_build.sh, pins_issue.sh and fuzz/issues.sh. No network:
lookups are faked, and git, nimble and gh are stubs.

    python3 tests/packaging/pins_test.py
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import pins
import shell

REPO = pins.ROOT
A, B = "a" * 40, "b" * 40


class CopyOfTheRepo(unittest.TestCase):
    """Each test edits its own copy of what pins.py reads."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.addCleanup(setattr, pins, "ROOT", REPO)
        paths = set(pins.dockerfiles() + pins.compose_files() + pins.workflow_files()
                    + pins.files(r".*\.sh", r".*\.py", r"requirements.*\.txt", r"Cargo\..*", r"go\.mod",
                                 r"package-lock\.json")
                    + [pins.DEPENDABOT])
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
            "the Node version": [(".github/workflows/windows.yml", r"node-version: .*",
                                  'node-version: "22.1.0"')],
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
            (ci, r"          persist-credentials: false\n", "", "without persist-cred"),
            (ci, r"persist-credentials: false", "persist-credentials: true", "without persist-cred"),
            (ci, r"^permissions:\n  contents: read\n", "", "no top-level `permissions:`"),
            (fuzz, r"^FROM (\S+)@\S+", r"FROM \1", "must be name:tag@sha256"),
            (fuzz, r"^FROM (\S+@sha256:)\S+", r"FROM \g<1>" + "0" * 64, "elsewhere"),
            (fuzz, r"^WORKDIR", "COPY --from=caddy:2 /a /a\nWORKDIR", "name it as a stage"),
            (compose, r"image: nginx:\S+", "image: nginx:1.27", "must be name:tag@sha256"),
            (compose, r"image: caddy:\S+@", "image: caddy:2.9@", "elsewhere"),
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


    def refuses(self, path, pattern, replacements, expected=""):
        """Each of REPLACEMENTS, in turn, is one problem more."""
        before = pins.read(path)
        for replacement in replacements:
            with self.subTest(replacement=replacement):
                self.edit(path, pattern, lambda _: replacement)
                try:
                    self.fails(expected)
                finally:
                    pins.write(path, before)

    def allows(self, path, pattern, replacements):
        before = pins.read(path)
        for replacement in replacements:
            with self.subTest(replacement=replacement):
                self.edit(path, pattern, lambda _: replacement)
                try:
                    self.assertEqual(pins.check(), [])
                finally:
                    pins.write(path, before)

    def test_uses_in_any_yaml_spelling(self):
        checkout = r"(?=- uses: actions/checkout@)"
        self.refuses(pins.CI, checkout, [f"{step}\n      " for step in (
            "- {uses: actions/checkout@v7}", '- "uses": actions/checkout@v7',
            "-   uses: actions/checkout@v7", "- uses : actions/checkout@v7",
            "- 'uses' : 'actions/checkout@v7'", "- uses: >-\n          actions/checkout@v7",
            f"- uses: actions/checkout@{A}", "- uses: docker://alpine:3", "- uses: evil/x@main # v1.0.0",
        )], "must be owner/repo@<commit>")
        self.refuses(pins.CI, checkout, ["- uses: ./tests/action\n      "], "is not in .github/actions")
        self.refuses(pins.CI, checkout, [f"- uses: Actions/Checkout@{A} # v7.0.1\n      "], "is pinned to")
        self.refuses(pins.CI, r"          persist-credentials: false\n",
                     ["          persist-credentials: false\n          repository: a/b\n"], "another repository")

    def test_permissions(self):
        top = r"^permissions:\n  contents: read\n"
        self.refuses(pins.CI, top, [
            "permissions: write-all\n", "permissions: read-all\n", "permissions: {contents: write}\n",
            '"permissions":\n  contents: read\n  packages: write\n'], "top-level `permissions:`")
        self.refuses(pins.CI, r"^  packaging:\n", [
            "  packaging:\n    permissions: write-all\n",
            "  packaging:\n    permissions: {contents: read, id-token: write}\n"], "job packaging has permissions")
        self.refuses(".github/workflows/pins.yml", r"      issues: write", ["      issues: write\n      actions: write"],
                     "job verify has permissions")
        self.refuses(pins.CI, r"^  pull_request:", ["  pull_request_target:"], "event pull_request_target")
        self.refuses(pins.CI, r"^jobs:", ["defaults: {run: {shell: python}}\njobs:"], "`defaults:`")

    def test_images_that_workflows_run(self):
        lint = r"rhysd/actionlint:\S+"
        self.refuses(pins.CI, lint, ["rhysd/actionlint", "rhysd/actionlint:1.7.12", "rhysd/actionlint:latest"],
                     "must be name:tag@sha256")
        self.refuses(pins.CI, r"^  packaging:\n", [
            "  packaging:\n    container: node:22\n", "  packaging:\n    container: {image: node:22}\n",
            "  packaging:\n    services:\n      db:\n        image: redis:7\n"], "must be name:tag@sha256")
        self.refuses(pins.CI, r"docker run --rm navi-h3", ["docker run --rm alpine:3.22"], "must be name:tag@sha256")
        self.refuses(pins.CI, r'image: "debian:12"', ['image: "evil/debian:12"'], "must be name:tag@sha256")
        self.refuses(pins.CI, r"docker run --rm navi-h3", [
            "docker pull navi-h3", "docker run --rm navi-h3 sh -c 'x'", "docker run --rm navi-h3 pip install x",
            "docker run --rm --pull always navi-h3"], "is not an allowed command")

    COMMANDS = [
        "curl -fsSL https://x.test/setup | bash -", "curl https://x.test/s \\\n  | sudo -E bash",
        "curl -o s https://x.test && sh s", 'sh -c "$(curl https://x.test)"', "bash <(curl https://x.test)",
        "curl https://x.test | python3", "wget -qO- https://x.test", "/usr/bin/curl https://x.test",
        "\\curl https://x.test", "c''url https://x.test", "echo `curl https://x.test`", "x=curl; $x https://x.test",
        "echo ' # '; curl https://x.test", "python3 -c 'import urllib'", "python3 - ", "perl -e 1", "xargs curl",
        "pip3 install h2", "pip3 install -r requirements.txt h2", "pip3 install -r requirements.txt && pip3 install h2",
        "pip3 --no-cache-dir install h2", "pip3.12 install h2", "python3 -m pip install h2",
        "pip3 install -r requirements.txt --index-url https://x.test", "npm install -g x", "npm ci", "npx x", "cargo install x",
        "cargo build --release", "go install x@latest", "gem install x", "git clone --depth 1 https://x.test/y",
        "git -c a=b clone https://x.test/y", "git fetch --depth 1 https://github.com/a/b main",
        "git fetch --depth 1 https://github.com/a/b \"$BRANCH\"", "git fetch --depth 1 https://x.test/b \"$OPENSSL_COMMIT\"",
        "nimble install -y x", "true \\\n && nimble -y install x", "if nimble install -y x; then true; fi",
        "! nimble install x", "env A=1 nimble install x", "bash -c 'nimble install x'", "A=1 nimble install x",
        "( nimble install x )", "{ nimble install x; }", "f() { nimble install x; }; f", "sudo nimble install x",
        "apt-get install -y ./x.deb", "apt-get install -y https://x.test/x.deb", "brew install evil/tap/x",
    ]

    def test_commands_in_images(self):
        fuzz = "tests/fuzz/Dockerfile"
        self.refuses(fuzz, r"^WORKDIR", [f"RUN {c}\nWORKDIR" for c in self.COMMANDS], fuzz)
        self.refuses(fuzz, r"^WORKDIR", [
            "RUN --network=host nimble install x\nWORKDIR", "RUN --mount=type=bind,from=caddy:2 true\nWORKDIR",
            "ADD https://x.test/y /y\nWORKDIR", "add https://x.test/y /y\nWORKDIR",
            'RUN ["curl", "https://x.test"]\nWORKDIR', "RUN <<EOF\ncurl https://x.test\nEOF\nWORKDIR",
            "ONBUILD RUN curl https://x.test\nWORKDIR", 'SHELL ["python3", "-c"]\nWORKDIR',
            "COPY --from=0 /a /a\nWORKDIR", 'CMD ["sh", "-c", "curl https://x.test | sh"]\nWORKDIR'], fuzz)
        self.refuses(fuzz, r"\A", ["# syntax=docker/dockerfile:1\n", "# escape=`\n"], "changes what builds")
        self.allows(fuzz, r"^WORKDIR", [
            "RUN true # curl https://x.test\nWORKDIR", "RUN apt-get update && apt-get install -y curl git\nWORKDIR",
            "RUN echo 'use curl or pip install'\nWORKDIR",
            "RUN if [ -d /x ]; then sudo apt-get install -y curl; else rm -rf /y; fi\nWORKDIR"])
        for change in ("ARG OPENSSL_COMMIT=main", "ARG OPENSSL_COMMIT", "ENV OPENSSL_COMMIT main",
                       "RUN OPENSSL_COMMIT=main; true"):
            self.refuses("tests/stress/Dockerfile.h3", r"^RUN git init -q /src/openssl",
                         [f"{change}\nRUN git init -q /src/openssl"], "must be an ARG with a full commit")

    def test_commands_in_workflows(self):
        step = r"run: bash tests/interop/highfd.sh"
        self.refuses(pins.CI, step, [
            "run: |\n          " + c.replace("\n", "\n          ") for c in self.COMMANDS], pins.CI)
        self.refuses(pins.CI, step, [
            '"run": curl https://x.test | sh', "run: bash tests/interop/none.sh",
            "run: echo ${{ github.head_ref }}", "run: x\n        shell: python",
            "run: x\n        shell: pwsh", "run: iwr https://x.test | iex\n        shell: pwsh"], pins.CI)
        self.refuses(pins.SETUP_WINDOWS, r"mingw64/mingw-w64-x86_64-openssl-\S+",
                     ["mingw64/other-1-any.pkg.tar.zst"], "is not an allowed PowerShell line")
        self.refuses(".github/workflows/windows.yml", r"        shell: bash\n", [""], "shell must be bash")
        self.refuses(pins.CI, r"node-version: .*", ["node-version: 22", "node-version: lts/*"], "floats")

    def test_commands_in_scripts(self):
        script = "tests/interop/highfd.sh"
        self.refuses(script, r"^set -.*", [c + "\n" for c in self.COMMANDS if not re.search(
            # What only the stricter list for CI refuses: no program that fetches is named.
            r"python3 -|perl|\$x|requirements.txt$", c)], script)
        self.refuses(script, r"^set -.*", [
            "bash <<EOF\ncurl https://x.test\nEOF", 'eval "$x"', "printf x | sh", "cmd=\"curl https://x.test\""], script)
        self.allows(script, r"^set -.*", [
            'curl -sk --max-time 2 "https://$host:$port/" >/dev/null 2>&1', "cat <<'EOF'\ncurl it's\nEOF",
            "command -v docker >/dev/null || echo 'docker required'"])

    def test_archives_are_verified(self):
        comparison = r'if \[ "\$got" != "\$sha256" \]; then'
        self.refuses(pins.SETUP_NIM, comparison, ["if false; then"], "does not have the pinned SHA-256")
        self.refuses(pins.DISTRO, r"sha256sum -c - >/dev/null \|\|", ["cat >/dev/null ||"],
                     "does not have the pinned SHA-256")

    def test_every_image_is_built_when_it_changes(self):
        for image in ("tests/fuzz/Dockerfile", "demos/sse/Dockerfile.server", "tests/stress/Dockerfile.h3"):
            self.refuses(pins.IMAGES, rf"^ +- {image}\n", [""],
                         f"no pull request builds {image}")
        for path in ("demos/**", "examples/websocket/**", "tests/stress/server/**", ".dockerignore", "tests/bench/**"):
            self.refuses(pins.IMAGES, rf"^ +- '{re.escape(path)}'\n", [""], "its paths do not cover")
        self.refuses(pins.IMAGES, r"^  schedule:\n.*\n", [""], "only a schedule covers")
        for name in ("tests/new/Dockerfile", "tools/Containerfile"):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            pins.write(name, "FROM scratch\n")
            self.fails(f"no pull request builds {name}")
            (self.root / name).unlink()

    def test_lock_files(self):
        self.refuses(pins.DEPENDABOT, r"^    directory: /tests/bench/clients/rust_client", ["    directory: /x"],
                     "cargo does not list")
        self.refuses(pins.DEPENDABOT, r"^    directory: /docs", ["    directory: /x"], "npm does not list")
        self.refuses("tests/bench/server/go.mod", r"\Z", ["\nrequire a.test/b v1.0.0\n"], "needs a go.sum")
        (self.root / "tests/bench/clients/rust_client/Cargo.lock").unlink()
        self.fails("has no Cargo.lock")


class Shell(unittest.TestCase):
    def test_reader(self):
        for text, expected in {
            "a 'b c' \"d$(e f)\" # g": ["e f", "a 'b c' d$(...)"],
            "case $x in a|b) c ;; *) d ;; esac; e": ["case $x in", "c", "d", "esac", "e"],
            "a <<'X' && b\nit's $(c)\nX\nd": ["a", "b", "d"],
            "a <<X\nit's $(c)\nX\nd": ["a", "c", "d"],
            "f() { a; }\nif ! b; then c; fi": ["a", "}", "b", "c", "fi"],
            "x=( a b ) c; [[ a && b < c ]] && d": ["c", "[[ a b c ]]", "d"],
            "echo $((1 + (2))) ${x:-$(a)}": ["a", "echo $((...)) ${x:-$(...)}"],
            "a |\n  b": ["a", "b"],
        }.items():
            with self.subTest(text=text):
                self.assertEqual([c.text for c in shell.commands(text) if c.words], expected)
        for text in ("a 'b", 'a "b', "a $(b", "a )", "case x in a) b", "a <<X\nb"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                shell.commands(text)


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

    def test_node(self):
        self.tag("nodejs/node", ("v22.99.0", A), ("v24.1.0", B))
        self.bump("node")
        for path in (pins.CI, ".github/workflows/windows.yml"):
            self.assertIn('node-version: "22.99.0"', pins.read(path))

    # --- verify

    def verify(self, *arguments):
        """(exit code, report) with every lookup answered as pinned, but for self.moves."""
        def run(*command):
            repository = command[3].removeprefix("https://github.com/")
            return "".join(f"{self.moves.get(name, commit)}\trefs/tags/v{label}\n" for name, (kind, where, label, commit)
                           in pins.releases().items() if kind == "tag" and where == repository)

        def api(path):
            self.asked.append(path)
            if "/compare/" in path:
                return {"ahead_by": 1 if path[-40:] in self.moves else 0}
            return {"assets": [{"name": name, "digest": "sha256:" + self.moves.get(name, value)}
                               for name, (kind, _, _, value) in pins.releases().items() if kind == "asset"]}

        self.asked, pins.run, pins.api = [], run, api
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = pins.main(["verify", *arguments])
        return code, out.getvalue()

    def test_verify(self):
        self.moves = {}
        self.assertEqual(self.verify(), (0, ""))
        openssl = pins.releases()["openssl"][3]
        for name in ("actions/checkout", "chronos", "nim", "nim-2.2.10-linux_x64.tar.xz", "nim-2.2.10.tar.xz", openssl):
            with self.subTest(name=name):
                self.moves = {name: A}
                code, report = self.verify()
                self.assertEqual(code, 1)
                self.assertEqual(report.count("\n| "), 2, report)     # the header and one pin
        # A pin moved to a commit that is not its label's.
        self.moves = {}
        self.edit(pins.DEPS, rf"^(zippy \S+) {pins.SHA}", rf"\1 {A}")
        self.moves = {"zippy": B}
        self.assertIn(f"| zippy | guzba/zippy 0.10.20 | `{A}` | `{B}` |", self.verify()[1])

    def test_verify_asks_only_about_changed_pins(self):
        git = ["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@t.test"]
        for command in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
            subprocess.run(git + command, check=True)
        self.moves = {"chronos": A}
        self.assertEqual(self.verify("--changed", "HEAD"), (0, ""))
        self.assertEqual(self.asked, [])
        self.edit(pins.DEPS, r"^chronos \S+", "chronos 4.6.1")
        self.assertEqual(self.verify("--changed", "HEAD")[0], 1)
        self.assertEqual(self.verify("--changed", "none")[0], 2)      # cannot tell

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

    SOURCES = {"checksums.nimble": 'srcDir = "src"', "src/checksums.nim": "top", "src/checksums/md5.nim": "md5",
               "src/checksums/private/x.nim": "x", "tests/t.nim": "left out by nimble"}

    def install(self, nimble, package="checksums"):
        checkout = "".join(f"mkdir -p $(dirname $2/{name}); echo '{text}' > $2/{name}\n"
                           for name, text in self.SOURCES.items())
        self.stub("git", f'case "$*" in *checkout*) {checkout} ;; esac')
        self.stub("nim", "exit 1")
        self.stub("nimble", nimble)
        return self.script("sh", pins.DEPS, "--dir", str(self.dir / "nimble"), package)

    def package(self, version, commit):
        folder = f'{self.dir}/nimble/pkgs2/checksums-{version}-0123'
        listing = "".join(f'      "/{name.removeprefix("src/")}",\n' for name in self.SOURCES if name[:5] != "tests")
        return (f"mkdir -p '{folder}'; cp -R checksums.nimble src/* '{folder}'; cat > '{folder}/nimblemeta.json' <<'X'\n"
                f'"vcsRevision": "{commit}",\n{listing}\nX')

    def test_a_nimble_that_installs_nothing_is_a_failure(self):
        result = self.install("echo 'Error: no'; exit 0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksums was not installed", result.stderr)

    def test_only_the_pinned_commit_and_version_will_do(self):
        version, commit, _ = pins.nim_packages()["checksums"]
        good = self.package(version, commit)
        self.assertEqual(self.install(good).returncode, 0)
        for bad in (self.package(version, A), self.package("9.9.9", commit),
                    f'{good}\n{self.package("9.9.9", commit)}', f'{good}\n{self.package("#head", commit)}',
                    f'{good}\nmkdir -p {self.dir}/nimble/pkgs/checksums-0.1.0'):
            shutil.rmtree(self.dir / "nimble")
            result = self.install(bad)
            self.assertNotEqual(result.returncode, 0, bad)
            self.assertIn("was not installed", result.stderr)

    def test_an_installed_package_has_to_be_unchanged(self):
        version, commit, _ = pins.nim_packages()["checksums"]
        good = self.package(version, commit)
        package = self.dir / f"nimble/pkgs2/checksums-{version}-0123"
        for name, change in {
            "modified": lambda: (package / "checksums/md5.nim").write_text("other"),
            "deleted": lambda: (package / "checksums/md5.nim").unlink(),
            "folder deleted": lambda: shutil.rmtree(package / "checksums/private"),
            "added": lambda: (package / "checksums/sha9.nim").write_text(""),
            "link added": lambda: (package / "std.nim").symlink_to("/dev/null"),
            "beside it": lambda: (package.parent / "checksums-#head-4567").mkdir(),
        }.items():
            with self.subTest(name=name):
                self.assertEqual(self.install(good).returncode, 0)
                self.assertEqual(self.install("exit 9").returncode, 0)   # nothing to install
                change()
                result = self.install("exit 9")
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, "has been changed|2 versions of checksums")
                shutil.rmtree(self.dir / "nimble")

    def test_an_empty_commit_is_not_the_pinned_one(self):
        result = self.install(self.package(*pins.nim_packages()["checksums"][:2]), "checksums=")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("names no commit", result.stderr)

    # --- installed_build.sh

    def test_installed_build_never_goes_online(self):
        version, commit, _ = pins.nim_packages()["checksums"]
        folder = '$(for a in "$@"; do case "$a" in (--nimbleDir:*) echo "${a#*:}" ;; esac; done)'
        dependency = self.package(version, commit).replace(f"{self.dir}/nimble", "$dir").replace("'$dir", "\"$dir").replace(
            "-0123'", '-0123"').replace("-0123/nimblemeta.json'", '-0123/nimblemeta.json"')
        self.install(f"""echo "$*" >> "{self.dir}/log"
dir="{folder}"
if [ -f checksums.nimble ]; then
{dependency}
fi""")
        (self.dir / "log").write_text("")
        result = self.script("bash", "tests/packaging/installed_build.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected exactly one installed navi", result.stderr)
        runs = (self.dir / "log").read_text().splitlines()
        self.assertEqual(len(runs), 2, runs)       # checksums, navi
        for run in runs:
            self.assertIn("--offline", run)

    # --- pins_issue.sh

    def issue(self, report, existing):
        """The gh commands run for REPORT when ISSUE is what `gh issue list` answers."""
        log = self.dir / "log"
        log.write_text("")
        self.stub("gh", f'if [ "$2" = list ]; then for filter; do :; done; jq -c "$filter" "{self.dir}/issue"; '
                        f'else echo "$2 $3" >> "{log}"; if [ $# -ge 5 ]; then for body; do :; done; '
                        f'printf %s "$body" > "{self.dir}/body"; fi; fi')
        # Somebody else's issue with that title never counts.
        ours = {"title": "Outdated pinned inputs", "author": {"login": "app/github-actions"}}
        theirs = {**ours, "number": 99, "state": "OPEN", "body": "", "author": {"login": "someone"}}
        (self.dir / "issue").write_text(json.dumps(
            [theirs] + ([{**ours, **json.loads(existing)}] if existing else [])))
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
        self.assertEqual(self.issue("", json.dumps(open_issue)), "edit 7\nclose 7\n")

    def test_a_reverted_bump_is_reported_again(self):
        self.issue("| nim |\n", json.dumps({"number": 7, "state": "OPEN", "body": "old"}))
        reported = (self.dir / "body").read_text()
        for state, expected in (("OPEN", "edit 7\nclose 7\n"), ("CLOSED", "edit 7\n")):
            before = json.dumps({"number": 7, "state": state, "body": reported})
            self.assertEqual(self.issue("", before), expected)
            closed = json.dumps({"number": 7, "state": "CLOSED", "body": (self.dir / "body").read_text()})
            self.assertEqual(self.issue("", closed), "")
            self.assertEqual(self.issue("| nim |\n", closed), "create --title\n")

    # --- tests/fuzz/issues.sh

    def fuzz_issues(self, jobs, logs, existing=()):
        """What the script does with these jobs: [(the gh command, the body of the issue)]."""
        for name, data in (("jobs", {"jobs": jobs}), ("issues", list(existing))):
            (self.dir / name).write_text(json.dumps(data))
        for job, log in logs.items():
            (self.dir / f"log{job}").write_bytes(log)
        for old in self.dir.glob("did*"):
            old.unlink()
        # As gh does, this one applies the filter that comes last.
        self.stub("gh", f"""cd "{self.dir}"
for last; do :; done
case "$1 $2 $3" in
  "api --paginate "*) exec jq -c "$last" jobs ;;
  "api --allow-escape-sequences "*/logs) id="${{3%/logs}}"; exec cat "log${{id##*/}}" ;;
  "issue list "*) exec jq -r "$last" issues ;;
esac
n=$(ls did* 2>/dev/null | wc -l | tr -d ' ')
{{ if [ "$2" = create ]; then echo "create $4"; else echo "$2 $3"; fi; cat "$last"; }} > did$n""")
        result = self.script("bash", "tests/fuzz/issues.sh", GH_REPO="o/r", RUN_ID="5", RUN_ATTEMPT="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        return [path.read_text().split("\n", 1) for path in sorted(self.dir.glob("did*"))]

    @staticmethod
    def job(number, name, conclusion, step=None):
        return {"id": number, "name": name, "conclusion": conclusion, "html_url": f"https://x/{number}",
                "steps": [{"name": "Set up job", "conclusion": "success"}] +
                         ([{"name": step, "conclusion": "failure"}] if step else [])}

    def test_an_issue_for_each_failed_fuzz_job(self):
        found = (b"Z boom \xff `$(touch pwned)` @someone\n"
                 b"Z == fuzz client-chronos: FINDING tests/fuzz/findings/client-chronos/crash-1a ==\n"
                 b"Z == fuzz client-chronos: FINDING tests/fuzz/findings/client-chronos/crash-2b ==\n")
        jobs = [self.job(1, "fuzz h1 (long)", "success"), self.job(2, "fuzz ws (long)", "skipped"),
                self.job(3, "fuzz client-chronos (long)", "failure", "Fuzz"),
                self.job(4, "fuzz h3 (long)", "failure", "Build the image"),
                self.job(5, "fuzz sse (long)", "cancelled"),           # and GitHub has no log of it
                self.job(6, "the runner reports a planted bug", "failure", "Run the self-test"),
                self.job(7, "open issues", None)]
        logs = {3: found, 4: b"Z no space left\n", 6: b"Z FINDING\n"}
        did = self.fuzz_issues(jobs, logs)
        self.assertEqual([command for command, _ in did],
                         ["create Nightly fuzz: client-chronos", "create Nightly fuzz: h3", "create Nightly fuzz: sse",
                          "create Nightly fuzz: the runner reports a planted bug"])
        bodies = [body for _, body in did]
        self.assertIn("gh run download 5 -n fuzz-client-chronos-finding -D tests/fuzz/findings\n", bodies[0])
        self.assertIn("NAVI_FUZZ_INPUT=tests/fuzz/findings/client-chronos/crash-1a nimble fuzz\n", bodies[0])
        self.assertIn("https://x/3", bodies[0])
        self.assertNotIn("boom", bodies[0])            # what it does stays in the log
        self.assertIn("Failed step: Build the image.", bodies[1])
        self.assertIn("lost the machine", bodies[2])
        self.assertIn("there may be a finding", bodies[2])
        self.assertIn("Run the self-test", bodies[3])

    def test_a_failure_with_an_open_issue_becomes_a_comment(self):
        jobs = [self.job(3, "fuzz client (long)", "failure", "Fuzz")]
        ours = {"login": "app/github-actions"}
        other = {"number": 8, "title": "Nightly fuzz: client-chronos", "author": ours}
        theirs = {"number": 10, "title": "Nightly fuzz: client", "author": {"login": "someone"}}
        self.assertEqual(self.fuzz_issues(jobs, {3: b""}, [other, theirs])[0][0], "create Nightly fuzz: client")
        same = {"number": 9, "title": "Nightly fuzz: client", "author": ours}
        self.assertEqual(self.fuzz_issues(jobs, {3: b""}, [other, same, theirs])[0][0], "comment 9")
        self.assertEqual(self.fuzz_issues([self.job(1, "fuzz h1 (long)", "success")], {}), [])


if __name__ == "__main__":
    unittest.main()
