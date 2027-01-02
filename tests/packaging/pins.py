#!/usr/bin/env python3
"""Keep the pinned inputs of CI and the Docker images consistent, and move them.

    python3 tests/packaging/pins.py check             no network; CI runs it on every PR
    python3 tests/packaging/pins.py verify [--changed REVISION]
                                                      look up whether each pinned commit is
                                                      still its release's (or only those that
                                                      differ from REVISION's)
    python3 tests/packaging/pins.py outdated          report newer releases, as Markdown
    python3 tests/packaging/pins.py bump NAME [VERSION]   rewrite one pin everywhere
    python3 tests/packaging/pins.py bump --all        ... or everything `outdated` lists

Dependabot (.github/dependabot.yml) moves what it understands: actions, base images,
Python and npm packages and Rust crates. This moves the rest: the Nim build, the Nim packages,
Node, the HTTP/3 toolchain, actionlint and MSYS2's OpenSSL. `check` and `verify` need
PyYAML; the lookups need git and an authenticated `gh`. None installs or runs anything
they look up: review the diff the report links to, then let the PR's CI judge the bump.
"""
import functools
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

import policy
import shell

ROOT = Path(__file__).resolve().parents[2]
DEPS = "tests/packaging/nimble_deps.sh"
SETUP_NIM = ".github/actions/setup-nim/action.yml"
SETUP_WINDOWS = ".github/actions/setup-navi-windows/action.yml"
DISTRO = "tests/packaging/distro_smoke.sh"
CI = ".github/workflows/ci.yml"
IMAGES = ".github/workflows/images.yml"
DEPENDABOT = ".github/dependabot.yml"
H3_IMAGES = ["tests/interop/http3/Dockerfile", "tests/stress/Dockerfile.h3",
             "tests/bench/Dockerfile.h3"]

SHA = r"[0-9a-f]{40}"
DIGEST = r"sha256:[0-9a-f]{64}"
VERSION = r"\d+(?:\.\d+)+"

# name -> (build argument, repository, release tags)
LIBRARIES = {
    # The 3.5 LTS line: moving to another one is a decision, not a bump.
    "openssl": ("OPENSSL_COMMIT", "openssl/openssl", r"openssl-(3\.5\.\d+)"),
    "nghttp3": ("NGHTTP3_COMMIT", "ngtcp2/nghttp3", r"v(\d+\.\d+\.\d+)"),
    "ngtcp2": ("NGTCP2_COMMIT", "ngtcp2/ngtcp2", r"v(\d+\.\d+\.\d+)"),
}
NODE = r"(node-version: *\"?)([\d.]+)"
MSYS2 = "https://repo.msys2.org/mingw/mingw64/"
MSYS2_OPENSSL = r"mingw-w64-x86_64-openssl-(3\.\d+\.\d+-\d+)-any\.pkg\.tar\.zst"

# setup-nim's archives (distro_smoke.sh builds the source one).
NIM_ARCHIVES = {SETUP_NIM: ["linux_x64.tar.xz", "macosx_arm64.tar.xz", "windows_x64.zip"]}


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def write(path, text):
    with open(ROOT / path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def files(*patterns):
    """Repo-relative paths, by file name. Not build output, nor hidden folders but .github."""
    skip = {"nimcache", "target", "node_modules", "corpus", "__pycache__", "nimbledeps", "htmldocs"}
    found = []
    for folder, folders, names in os.walk(ROOT):
        folders[:] = sorted(d for d in folders if d not in skip and (d[0] != "." or d == ".github"))
        for name in sorted(names):
            if any(re.fullmatch(p, name, re.I) for p in patterns):
                found.append((Path(folder) / name).relative_to(ROOT).as_posix())
    return sorted(found)


def dockerfiles():
    return files(r".*(Dockerfile|Containerfile).*")


def compose_files():
    return files(r"(docker-)?compose.*\.ya?ml")


def workflow_files():
    return [f for f in files(r".*\.ya?ml") if f.startswith((".github/workflows/", ".github/actions/"))]


def code(text):
    """The lines of a shell script, Dockerfile or YAML file without comments, numbered,
    with backslash continuations joined."""
    joined, start = "", 0
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        line = re.sub(r"\s#\s.*", "", line)
        if not joined:
            start = number
        if line.rstrip().endswith("\\"):
            joined += line.rstrip()[:-1] + " "
            continue
        yield start, joined + line
        joined = ""
    if joined:
        yield start, joined


# --- the pins ------------------------------------------------------------------

def nim_packages():
    """name -> (version, commit, url), from nimble_deps.sh's table."""
    table = re.search(r"<<'PACKAGES'\n(.*?)\nPACKAGES\n", read(DEPS), re.S)
    rows = [line.split() for line in table[1].splitlines()] if table else []
    return {row[0]: tuple(row[1:4]) for row in rows}


def repeated_pins():
    """What is written in several places: name -> [(where, value)]. Every place listed
    here must hold the value, so a pattern that stops matching is an error too."""
    def grab(path, pattern):
        return [(path, m) for m in re.findall(pattern, read(path), re.M)] or [(path, None)]

    pins = {
        "the Nim version": grab(SETUP_NIM, r'NIM_VERSION: "([^"]+)"')
        + grab(DISTRO, r'^nim_version="([^"]+)"')
        + grab(DEPS, r'\[\{"version":"([^"]+)"\}\]'),
        "the Nim build": grab(SETUP_NIM, r"NIM_BUILD: (\S+)")
        + grab(DISTRO, r'^nim_build="([^"]+)"'),
        "the Node version": [(path, version) for path in workflow_files() for version in
                             re.findall(r"node-version: *[\"']?([^\"'\s]+)", read(path))]
        or [(CI, None)],
        "the vortex commit": grab("tests/stress/Dockerfile.h3", r"^ARG VORTEX_REF=(\S+)")
        + [(DEPS, nim_packages().get("vortex", (None, None))[1])],
    }
    for path in dockerfiles():
        if "nimlang/nim" in read(path):
            pins["the Nim version"] += grab(path, r"^FROM nimlang/nim:([^@\s]+)")
    for name, (argument, _, _) in LIBRARIES.items():
        pins[f"the {name} commit"] = [
            p for path in H3_IMAGES for p in grab(path, rf"^ARG {argument}=(\S+)")]
    return pins


# --- check ---------------------------------------------------------------------

# Workflows get no more than this. Every job not listed here has its workflow's top level.
READ_ONLY = ({}, {"contents": "read"})
JOB_PERMISSIONS = {
    (".github/workflows/docs.yml", "deploy"): {"pages": "write", "id-token": "write"},
    (".github/workflows/fuzz.yml", "fuzz"): {"contents": "read", "actions": "read"},
    (".github/workflows/fuzz.yml", "issues"): {"contents": "read", "actions": "read", "issues": "write"},
    (".github/workflows/pins.yml", "report"): {"contents": "read", "issues": "write"},
    (".github/workflows/pins.yml", "verify"): {"contents": "read", "issues": "write"},
    (".github/workflows/skip-ci.yml", "scope"): {"pull-requests": "read"},
}
# None of these gives a fork's code a token that can write, or a secret.
EVENTS = {"push", "pull_request", "schedule", "workflow_dispatch"}
# The distros job tests what a user's stock image has today, so these float on purpose.
STOCK_IMAGES = r"(debian|ubuntu|fedora|alpine):[\w.]+"
INSTRUCTIONS = {"FROM", "RUN", "COPY", "ARG", "ENV", "WORKDIR", "EXPOSE", "USER", "LABEL",
                "CMD", "ENTRYPOINT"}


class Text(str):
    """A YAML scalar, with its line and what follows it there."""
    line, after = 0, ""


@functools.lru_cache(maxsize=None)
def yaml_tree(source):
    """YAML as dicts, lists and Text, in whatever way it is spelled."""
    try:
        import yaml
    except ImportError:
        raise SystemExit("pins: this needs PyYAML (Debian and Ubuntu: python3-yaml)")
    lines = source.splitlines()

    def convert(node):
        if isinstance(node, yaml.MappingNode):
            keys = [k.value for k, _ in node.value]
            if len(set(map(str, keys))) != len(keys) or "<<" in keys:
                raise ValueError(f"line {node.start_mark.line + 1}: duplicate or merged keys")
            return {k.value: convert(v) for k, v in node.value}
        if isinstance(node, yaml.SequenceNode):
            return [convert(v) for v in node.value]
        text = Text(node.value)
        text.line = node.start_mark.line + (2 if node.style in ("|", ">") else 1)
        if node.end_mark.line < len(lines) and node.style not in ("|", ">"):
            text.after = lines[node.end_mark.line][node.end_mark.column:].strip()
        return text

    try:
        return convert(yaml.compose(source, Loader=yaml.SafeLoader))
    except yaml.YAMLError as error:
        raise ValueError(f"not readable as YAML: {error}")


def mappings(tree):
    if isinstance(tree, dict):
        yield tree
    for child in tree.values() if isinstance(tree, dict) else tree if isinstance(tree, list) else ():
        yield from mappings(child)


def with_matrix(text, job):
    """TEXT once for each value of the matrix expressions in it. Any other expression in a
    command would be pasted into the shell, so it is an error: it belongs in `env:`."""
    results = [str(text)]
    matrix = (job.get("strategy") or {}).get("matrix") or {}
    for expression, name in sorted(set(re.findall(r"(\$\{\{\s*(.*?)\s*\}\})", text))):
        key = name.removeprefix("matrix.")
        values = matrix.get(key, []) if isinstance(matrix, dict) and key != name else None
        if isinstance(values, list):
            values = values + [row[key] for row in matrix.get("include", []) if key in row]
        if not isinstance(values, list) or not values:
            raise ValueError(f"line {text.line}: {expression} in a command: pass it through env:")
        results = [r.replace(expression, v) for r in results for v in dict.fromkeys(values)]
    return results


def refuses_wrong_archive(path, script):
    """Whether SCRIPT, given a download that is not the pinned one, stops before unpacking
    it. Runs it with a fake curl and tar; then again with the fake's own hash pinned, when it
    has to get as far as tar, or the first run proved nothing."""
    archive = b"not the pinned archive"
    fake = hashlib.sha256(archive).hexdigest()

    def unpacked(text):
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            for name, body in {
                "curl": 'while [ $# -gt 1 ]; do if [ "$1" = -o ]; then out="$2"; fi; shift; done\n'
                        f'printf %s "{archive.decode()}" > "$out"',
                "System32/tar.exe": f'echo > "{home}/unpacked"',
                "tar": f'echo > "{home}/unpacked"',
                "cygpath": 'shift; echo "$1"',
                "sleep": "", "apt-get": "",
            }.items():
                program = home / name
                program.parent.mkdir(exist_ok=True)
                program.write_text(f"#!/bin/sh\n{body}\n")
                program.chmod(0o755)
            result = subprocess.run(["bash", "-c", text], capture_output=True, timeout=60, cwd=home, env={
                "PATH": f"{home}:{os.environ['PATH']}", "HOME": folder, "RUNNER_TEMP": folder,
                "TMPDIR": folder, "SYSTEMROOT": folder, "GITHUB_PATH": f"{folder}/path",
                "NIM_VERSION": "1.0.0", "NIM_BUILD": "build", "PLATFORM": path.partition(" ")[2],
                "RUNNER_OS": path.partition(" ")[2].partition("-")[0]})
            return (home / "unpacked").exists(), result.returncode

    wrong = unpacked(script)
    return wrong[0] is False and wrong[1] != 0 and unpacked(re.sub(r"\b[0-9a-f]{64}\b", fake, script))[0]


@functools.lru_cache(maxsize=None)
def script_problems(path, source):
    """[(line, problem)] for a .sh file."""
    try:
        found = [(c.line, policy.script_command(c, path)) for c in shell.commands(source)]
    except ValueError as error:
        found = [(0, str(error))]
    return [(line, text) for line, text in found if text]


@functools.lru_cache(maxsize=None)
def unverified_downloads(setup_nim, distro):
    """The files whose script unpacks an archive without comparing its SHA-256."""
    runs = [(SETUP_NIM, platform, setup_nim) for platform in ("Linux-X64", "macOS-ARM64", "Windows-X64")]
    # The part before the packages needs the distro itself.
    runs.append((DISTRO, "", distro.replace(". /etc/os-release", "ID=debian PRETTY_NAME=test")))
    return sorted({path for path, platform, script in runs
                   if not refuses_wrong_archive(f"{path} {platform}", script)})


class Checker:
    def __init__(self):
        self.problems = []
        self.actions = {}
        self.built = set()          # the Dockerfiles built for pull requests
        self.dockerfiles = dockerfiles()
        self.composes = compose_files()
        self.scripts = set(files(r".*\.(sh|py)"))
        self.images = {}            # what workflows run: job containers, `docker run`

    def problem(self, path, line, text):
        self.problems.append(f"{path}:{line}: {text}" if line else f"{path}: {text}")

    def tree(self, path):
        try:
            return yaml_tree(read(path)) or {}
        except ValueError as error:
            self.problem(path, 0, str(error))
            return {}

    def image(self, path, line, reference, seen):
        parts = re.fullmatch(rf"([\w./-]+):([\w.-]+)@({DIGEST})", reference)
        if not parts:
            self.problem(path, line, f"image {reference} must be name:tag@sha256:<digest>")
        elif seen.setdefault(parts[1], reference) != reference:
            self.problem(path, line, f"{reference} is {seen[parts[1]]} elsewhere")

    # --- repeated pins

    def repeated(self):
        for name, places in repeated_pins().items():
            if len({value for _, value in places}) != 1 or places[0][1] is None:
                listing = "".join(f"\n    {path}: {value or 'not found'}" for path, value in places)
                self.problems.append(f"{name} differs between files:{listing}")
        for name, (version, commit, url) in nim_packages().items():
            if not (re.fullmatch(VERSION, version) and re.fullmatch(SHA, commit)
                    and url.startswith("https://github.com/")):
                self.problem(DEPS, 0, f"{name} needs a version, a full commit hash and a GitHub URL")

    # --- workflows

    def workflow(self, path):
        tree = self.tree(path)
        for mapping in mappings(tree):
            if "uses" in mapping:
                self.uses(path, mapping)
            for name, value in (mapping.get("with") or {}).items() if isinstance(mapping.get("with"), dict) else ():
                if name.endswith("-version") and not re.fullmatch(VERSION, value):
                    self.problem(path, value.line, f"{name}: {value} floats: name the exact version")
        jobs = {"": tree.get("runs", {})} if "runs" in tree else tree.get("jobs") or {}
        if path.startswith(".github/workflows/"):
            self.privileges(path, tree)
        self.for_pull_requests = "pull_request" in (tree.get("on") or ())
        for name, job in jobs.items():
            containers = [job.get("container"), *(job.get("services") or {}).values()]
            for used in filter(None, containers):
                reference = used.get("image", Text("")) if isinstance(used, dict) else used
                self.image(path, reference.line, reference, self.images)
            for step in job.get("steps") or []:
                if "run" in step:
                    self.run(path, name, job, step)

    def privileges(self, path, tree):
        if "permissions" not in tree:
            self.problem(path, 0, "no top-level `permissions:`, so its jobs get the default token")
        elif tree["permissions"] not in READ_ONLY:
            self.problem(path, 0, "top-level `permissions:` must be `{}` or `contents: read`")
        for name, job in (tree.get("jobs") or {}).items():
            wanted = job.get("permissions", {})
            if wanted not in READ_ONLY and wanted != JOB_PERMISSIONS.get((path, name)):
                self.problem(path, 0, f"job {name} has permissions that JOB_PERMISSIONS in pins.py does not list")
        events = tree.get("on") or []
        for event in [events] if isinstance(events, str) else events:
            if event not in EVENTS:
                self.problem(path, 0, f"event {event} is not one of {', '.join(sorted(EVENTS))}")
        if any("defaults" in place for place in (tree, *(tree.get("jobs") or {}).values())):
            self.problem(path, 0, "`defaults:` changes the shell unseen: name it in the step")

    def uses(self, path, step):
        used = step["uses"]
        if not isinstance(used, Text):
            return self.problem(path, 0, "`uses:` must be a string")
        if used.startswith("./"):
            if f"{used[2:]}/action.yml" not in workflow_files():
                self.problem(path, used.line, f"`uses: {used}` is not in .github/actions")
            return
        pinned = re.fullmatch(rf"([\w.-]+/[\w./-]+)@({SHA})", used)
        label = re.fullmatch(rf"# (v{VERSION})", used.after)
        if not pinned or not label:
            return self.problem(path, used.line,
                                f"`uses: {used}` must be owner/repo@<commit> # vX.Y.Z")
        pin = (pinned[2], label[1])
        first = self.actions.setdefault(pinned[1].lower(), pin)
        if first != pin:
            self.problem(path, used.line, f"{pinned[1]} is pinned to {first[1]} elsewhere")
        if pinned[1].lower() == "actions/checkout":
            settings = step.get("with") or {}
            if settings.get("persist-credentials") != "false":
                self.problem(path, used.line, "checkout without persist-credentials: false")
            if "repository" in settings:
                self.problem(path, used.line, "checkout of another repository")

    def run(self, path, name, job, step):
        script, kind = step["run"], step.get("shell")
        if kind == "pwsh":
            for text in policy.powershell(script):
                self.problem(path, script.line, text)
            return
        if kind not in (None, "bash") or (kind is None and "windows" in job.get("runs-on", "")):
            return self.problem(path, script.line, "the step's shell must be bash (or pwsh, named)")
        try:
            for variant in with_matrix(script, job):
                for command in shell.commands(variant, script.line):
                    form = self.command(path, command)
                    if form:
                        self.form(path, name, job, step, command, form.groupdict())
        except ValueError as error:
            self.problem(path, 0, str(error))

    def form(self, path, name, job, step, command, form):
        """What a form's named parts have to be, in a workflow."""
        target = form.get("script") or form.get("python")
        if target and target not in self.scripts:
            self.problem(path, command.line, f"{target} is not a file of this repository")
        if form.get("image") and not re.fullmatch(r"navi-[\w-]+", form["image"]):   # built here
            stock = (path, name) == (CI, "distros") and re.fullmatch(STOCK_IMAGES, form["image"])
            if not stock:
                self.image(path, command.line, form["image"], self.images)
        if form.get("dockerfile"):
            variable = re.fullmatch(r"\$(\w+)", form["dockerfile"])
            named = (step.get("env") or {}).get(variable[1], Text("")) if variable else form["dockerfile"]
            for dockerfile in with_matrix(named, job) if variable else [named]:
                if dockerfile not in self.dockerfiles:
                    self.problem(path, command.line, f"{dockerfile} is not a Dockerfile of this repository")
                if self.for_pull_requests:
                    self.built.add(dockerfile)
        if form.get("compose"):
            if form["compose"] not in self.composes:
                self.problem(path, command.line, f"{form['compose']} is not a compose file of this repository")
            if self.for_pull_requests:
                self.built.update(self.compose_builds(form["compose"]))
        if form.get("commit"):
            self.problem(path, command.line, "git fetch in a workflow: use actions/checkout or nimble_deps.sh")

    def command(self, path, command):
        text, form = policy.ci_command(command, path)
        if text:
            self.problem(path, command.line, text)
        return form

    # --- images

    def compose_builds(self, path):
        folder = os.path.dirname(path)
        for mapping in mappings(self.tree(path)):
            build = mapping.get("build")
            if build:
                context = build if isinstance(build, str) else build.get("context", ".")
                name = "Dockerfile" if isinstance(build, str) else build.get("dockerfile", "Dockerfile")
                yield os.path.normpath(os.path.join(folder, context, name))

    def compose(self, path, seen):
        for mapping in mappings(self.tree(path)):
            if "image" in mapping:
                self.image(path, mapping["image"].line, mapping["image"], seen)
            for key in ("dockerfile_inline", "additional_contexts", "include", "extends"):
                if key in mapping:
                    self.problem(path, 0, f"`{key}:` is not checked, so it is not allowed")
            for key in ("command", "entrypoint"):
                words = mapping.get(key) or []
                self.starts(path, 0, [words] if isinstance(words, str) else words)
        for dockerfile in self.compose_builds(path):
            if dockerfile not in self.dockerfiles:
                self.problem(path, 0, f"it builds {dockerfile}, which is not in this repository")

    def starts(self, path, line, words):
        """A container's own command."""
        if policy.fetchers(words):
            self.problem(path, line, "a container that starts by fetching something")

    def dockerfile(self, path, seen):
        try:
            instructions = shell.dockerfile(read(path))
        except ValueError as error:
            return self.problem(path, 0, str(error))
        stages = {"scratch"}
        for line, name, flags, rest in instructions:
            if name == "ADD":
                self.problem(path, line, "ADD can download: use COPY")
            elif name not in INSTRUCTIONS:
                self.problem(path, line, f"instruction {name} is not checked, so it is not allowed")
            elif name == "FROM":
                base = re.fullmatch(r"(\S+)(?:\s+AS\s+(\S+))?", rest, re.I)
                if base and base[1].lower() not in stages:
                    self.image(path, line, base[1], seen)
                stages.add((base and base[2] or "").lower())
            elif name == "COPY":
                for flag in flags:
                    source = re.fullmatch(r"--from=(\S+)", flag)
                    if source and source[1].lower() not in stages:
                        self.problem(path, line, f"{flag}: Dependabot only sees FROM lines; "
                                                 "name it as a stage")
            elif name == "RUN":
                if flags:
                    self.problem(path, line, f"RUN {flags[0]} is not allowed")
                try:
                    for command in shell.commands(rest, line):
                        form = self.command(path, command)
                        if form:
                            self.build_form(path, command, form.groupdict())
                except ValueError as error:
                    self.problem(path, line, str(error))
            elif name in ("CMD", "ENTRYPOINT"):
                self.starts(path, line, re.findall(r'[^\s",\[\]]+', rest))

    def build_form(self, path, command, form):
        script = form.get("script")
        if script and os.path.basename(script) != os.path.basename(DEPS):
            self.problem(path, command.line, f"{script}: an image runs only nimble_deps.sh while it is built")
        commit = form.get("commit")
        if commit:
            values = re.findall(rf"\b{commit}(?:=|\s+)(\S*)", re.sub(r"\$\{?" + commit, "", read(path)))
            if not values or not all(re.fullmatch(SHA, v) for v in values):
                self.problem(path, command.line, f"${commit} must be an ARG with a full commit hash")
        for used in ("dockerfile", "image", "compose", "python"):
            if form.get(used):
                self.problem(path, command.line, f"`{command.text[:80]}` in an image")

    def coverage(self):
        """Every Dockerfile is built by a pull request, and images.yml runs when its images change."""
        for path in self.dockerfiles:
            if path not in self.built:
                self.problem(IMAGES, 0, f"no pull request builds {path}: add it to the matrix")
        tree = self.tree(IMAGES)
        events = tree.get("on") or {}
        paths = (events.get("pull_request") or {}).get("paths") or []
        listed = {str(i) for job in (tree.get("jobs") or {}).values()
                  for i in ((job.get("strategy") or {}).get("matrix") or {}).get("image", [])}

        def covered(source):
            return any(re.fullmatch(glob(p), name) for p in paths for name in (source, f"{source}/x"))

        for path in sorted(listed & set(self.dockerfiles)):
            context = os.path.dirname(path) if path.endswith(".server") else "."
            try:
                copies = [rest.split()[:-1] for _, name, flags, rest in shell.dockerfile(read(path))
                          if name == "COPY" and not any(f.startswith("--from") for f in flags)]
            except ValueError:
                continue        # reported already
            for source in {path, ".dockerignore", *(os.path.normpath(os.path.join(context, s))
                                                    for words in copies for s in words)}:
                if source in (".", "src"):
                    if "schedule" not in events:
                        self.problem(IMAGES, 0, f"{path} copies {source}, which only a schedule covers")
                elif not covered(source):
                    self.problem(IMAGES, 0, f"its paths do not cover {source}, which {path} uses")

    # --- the rest

    def scripts_and_locks(self):
        for path in files(r".*\.sh"):
            for line, text in script_problems(path, read(path)):
                self.problem(path, line, text)
        for path in unverified_downloads(self.setup_nim_script(), read(DISTRO)):
            self.problem(path, 0, "unpacks an archive that does not have the pinned SHA-256")
        for path in files(r"requirements.*\.txt"):
            for number, line in code(read(path)):
                if line.strip() and not re.match(r"[\w.\[\],-]+==\S+(\s*;.*?)?\s+--hash=sha256:", line):
                    self.problem(path, number, "not locked by version and hash: regenerate it from "
                                               "requirements.in (see TESTING.md)")
        for path in files(r"go\.mod"):
            if "require" in read(path):
                self.problem(path, 0, "needs a go.sum and an entry in dependabot.yml")
        for path in files(r"Cargo\.toml"):
            if not (ROOT / os.path.dirname(path) / "Cargo.lock").exists():
                self.problem(path, 0, "has no Cargo.lock")

    def setup_nim_script(self):
        steps = self.tree(SETUP_NIM).get("runs", {}).get("steps", [])
        return next((str(s["run"]) for s in steps if "curl" in s.get("run", "")), "")

    def dependabot(self):
        """A directory Dependabot is not told about is never updated."""
        listed = {}
        for entry in (self.tree(DEPENDABOT) if (ROOT / DEPENDABOT).exists() else {}).get("updates", []):
            listed.setdefault(entry["package-ecosystem"], set()).update(
                entry.get("directories", [entry.get("directory")]))
        for ecosystem, paths in {
            "github-actions": ["x"],
            "docker": self.dockerfiles,
            "docker-compose": [f for f in self.composes if any("image" in m for m in mappings(self.tree(f)))],
            "pip": files(r"requirements.*\.txt"),
            "cargo": files(r"Cargo\.lock"),
            "npm": files(r"package-lock\.json"),
        }.items():
            for folder in sorted({"/" + os.path.dirname(f) for f in paths} - listed.get(ecosystem, set())):
                self.problem(DEPENDABOT, 0, f"{ecosystem} does not list {folder}")

    def all(self):
        self.repeated()
        # Base images and compose images are compared apart: different pull requests of
        # Dependabot move them, neither of which could pass a comparison between them.
        bases, composed = {}, {}
        for path in workflow_files():
            self.workflow(path)
        for path in self.dockerfiles:
            self.dockerfile(path, bases)
        for path in self.composes:
            self.compose(path, composed)
        self.coverage()
        self.scripts_and_locks()
        self.dependabot()
        return list(dict.fromkeys(self.problems))


def glob(pattern):
    """GitHub's path filter as a regular expression."""
    parts = re.split(r"(\*\*/|\*\*|\*)", pattern)
    return "".join({"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*"}.get(p, re.escape(p)) for p in parts)


def check():
    return Checker().all()


# --- lookups -------------------------------------------------------------------

def retry(action, what):
    for attempt in range(1, 5):
        try:
            return action()
        except (OSError, subprocess.SubprocessError) as error:
            detail = getattr(error, "stderr", None) or error
            if attempt == 4:
                raise SystemExit(f"pins: {what} failed: {detail}")
            time.sleep(attempt * 3)


def run(*command):
    return retry(lambda: subprocess.run(
        command, check=True, capture_output=True, text=True, timeout=120).stdout,
        " ".join(command))


def api(path):
    return json.loads(run("gh", "api", path))


def fetch(url, headers=None, method="GET"):
    def once():
        request = urllib.request.Request(url, headers=headers or {}, method=method)
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.headers, response.read().decode("utf-8", "replace")
    return retry(once, url)


def key(version):
    return [int(n) for n in re.findall(r"\d+", version)]


def tags(repository, pattern):
    """version -> commit, for the tags that match PATTERN whole."""
    found = {}
    for line in run("git", "ls-remote", "--tags", f"https://github.com/{repository}").splitlines():
        commit, ref = line.split("\t")
        tag = re.fullmatch(rf"refs/tags/(?:{pattern})(\^{{}})?", ref)
        # An annotated tag has a second line, ^{}, with the commit it points at.
        if tag and re.fullmatch(SHA, commit) and (tag[2] or tag[1] not in found):
            found[tag[1]] = commit
    return found


def image_digest(image, tag):
    token = json.loads(fetch("https://auth.docker.io/token?service=registry.docker.io"
                             f"&scope=repository:{image}:pull")[1])["token"]
    headers, _ = fetch(f"https://registry-1.docker.io/v2/{image}/manifests/{tag}", {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.oci.image.index.v1+json, "
                  "application/vnd.docker.distribution.manifest.list.v2+json"}, "HEAD")
    digest = headers["Docker-Content-Digest"] or ""
    if not re.fullmatch(DIGEST, digest):
        raise SystemExit(f"pins: no digest for {image}:{tag}")
    return digest


def newest(versions, name, wanted=None):
    if wanted:
        if wanted not in versions:
            raise SystemExit(f"pins: {name} has no release {wanted}")
        return wanted
    if not versions:
        raise SystemExit(f"pins: found no release of {name}")
    return max(versions, key=key)


def pinned_image(image, path):
    found = re.search(rf"{re.escape(image)}:([\w.-]+)@({DIGEST})", read(path))
    return found.group(1, 2)


# --- one kind of pin at a time ---------------------------------------------------
#
# Each takes the wanted version (None for the newest) and returns None when the pin is
# already there, or (pinned, new, link to the changes, function that rewrites the files).

def rewrite(edits):
    """Apply {path: [(pattern, replacement)]}. Every pattern must match."""
    for path, changes in edits.items():
        text = read(path)
        for pattern, replacement in changes:
            text, count = re.subn(pattern, lambda m: m.expand(replacement), text, flags=re.M)
            if not count:
                raise SystemExit(f"pins: nothing in {path} matches {pattern}")
        write(path, text)


def move_package(name, wanted):
    version, commit, url = nim_packages()[name]
    repository = url.removeprefix("https://github.com/")
    if wanted and re.fullmatch(SHA, wanted):   # vortex has no releases to name
        manifest = fetch(f"https://raw.githubusercontent.com/{repository}/{wanted}/{name}.nimble")[1]
        new, new_commit = re.search(rf'^version\s*=\s*"({VERSION})"', manifest, re.M)[1], wanted
    else:
        versions = tags(repository, rf"v?({VERSION})")
        new = newest(versions, name, wanted)
        new_commit = versions[new]
    if new_commit == commit or (not wanted and key(new) <= key(version)):
        return None
    edits = {DEPS: [(rf"^{name} \S+ {SHA} ", f"{name} {new} {new_commit} ")]}
    if name == "vortex":
        edits["tests/stress/Dockerfile.h3"] = [(r"^ARG VORTEX_REF=.*", f"ARG VORTEX_REF={new_commit}")]
    return (version, new, f"https://github.com/{repository}/compare/{commit}...{new_commit}",
            lambda: rewrite(edits))


def move_library(name, wanted):
    argument, repository, pattern = LIBRARIES[name]
    commit = re.search(rf"^ARG {argument}=(\S+)", read(H3_IMAGES[0]), re.M)[1]
    versions = tags(repository, pattern)
    new = newest(versions, name, wanted)
    if versions[new] == commit:
        return None
    # The pin may be a later commit of the branch than the last release.
    if not wanted and api(f"repos/{repository}/compare/{commit}...{versions[new]}")["ahead_by"] == 0:
        return None
    change = [(rf"^# .*\n(?=ARG {argument}=)", f"# {name} {new}.\n"),
              (rf"^ARG {argument}=.*", f"ARG {argument}={versions[new]}")]
    return (commit[:12], new, f"https://github.com/{repository}/compare/{commit}...{versions[new]}",
            lambda: rewrite({path: change for path in H3_IMAGES}))


def move_nim(_, wanted):
    version = re.search(r'NIM_VERSION: "([^"]+)"', read(SETUP_NIM))[1]
    # Stable releases have an even minor version. The builds are named after the commit.
    versions = {v: c for v, c in tags("nim-lang/Nim", rf"v({VERSION})").items() if key(v)[1] % 2 == 0}
    builds = {}
    for line in run("git", "ls-remote", "--tags", "https://github.com/nim-lang/nightlies").splitlines():
        build = re.fullmatch(rf"{SHA}\trefs/tags/(\d{{4}}-\d\d-\d\d-version-\d+-\d+-({SHA}))", line)
        if build:
            builds[build[2]] = build[1]
    versions = {v: c for v, c in versions.items() if c in builds}
    new = newest(versions, "nim", wanted)
    if new == version or (not wanted and key(new) < key(version)):
        return None
    build = builds[versions[new]]

    def apply():
        assets = {a["name"]: a["digest"].removeprefix("sha256:")
                  for a in api(f"repos/nim-lang/nightlies/releases/tags/{build}")["assets"]}
        digest = image_digest("nimlang/nim", new)
        edits = {
            SETUP_NIM: [(r'NIM_VERSION: ".*"', f'NIM_VERSION: "{new}"'),
                        (r"NIM_BUILD: .*", f"NIM_BUILD: {build}"),
                        (r"# The build of nim-lang/Nim's v\S+ commit",
                         f"# The build of nim-lang/Nim's v{new} commit")]
            + [(rf"({re.escape(end)}\"\n\s*sha256=)[0-9a-f]{{64}}", rf"\g<1>{assets[f'nim-{new}-{end}']}")
               for end in NIM_ARCHIVES[SETUP_NIM]],
            DISTRO: [(r'^nim_version=".*"', f'nim_version="{new}"'),
                     (r'^nim_build=".*"', f'nim_build="{build}"'),
                     (r'^nim_sha256=".*"', f'nim_sha256="{assets[f"nim-{new}.tar.xz"]}"')],
            DEPS: [(r'\[\{"version":"[^"]+"\}\]', f'[{{"version":"{new}"}}]')],
        }
        for path in dockerfiles():
            if "nimlang/nim" in read(path):
                edits[path] = [(rf"nimlang/nim:\S+@{DIGEST}", f"nimlang/nim:{new}@{digest}")]
        rewrite(edits)
    return version, new, f"https://github.com/nim-lang/Nim/compare/v{version}...v{new}", apply


def move_nim_image(_, wanted):
    """The same Nim on a rebuilt base system."""
    if wanted:
        raise SystemExit("pins: nim-image follows the Nim version; it takes no version")
    paths = [p for p in dockerfiles() if "nimlang/nim" in read(p)]
    tag, digest = pinned_image("nimlang/nim", paths[0])
    new = image_digest("nimlang/nim", tag)
    if new == digest:
        return None
    return (digest[7:19], new[7:19], "https://hub.docker.com/r/nimlang/nim/tags",
            lambda: rewrite({p: [(rf"nimlang/nim:{re.escape(tag)}@{DIGEST}",
                                  f"nimlang/nim:{tag}@{new}")] for p in paths}))


def move_actionlint(_, wanted):
    version, _ = pinned_image("rhysd/actionlint", CI)
    new = newest(tags("rhysd/actionlint", rf"v({VERSION})"), "actionlint", wanted)
    if new == version or (not wanted and key(new) < key(version)):
        return None
    return (version, new, f"https://github.com/rhysd/actionlint/compare/v{version}...v{new}",
            lambda: rewrite({CI: [(rf"rhysd/actionlint:\S+@{DIGEST}",
                                   f"rhysd/actionlint:{new}@{image_digest('rhysd/actionlint', new)}")]}))


def move_node(_, wanted):
    # The 22 line: moving to another one is a decision, like OpenSSL's.
    version = re.search(NODE, read(CI))[2]
    new = newest(tags("nodejs/node", r"v(22\.\d+\.\d+)"), "node", wanted)
    if new == version or (not wanted and key(new) < key(version)):
        return None
    paths = [p for p in workflow_files() if re.search(NODE, read(p))]
    return (version, new, f"https://github.com/nodejs/node/compare/v{version}...v{new}",
            lambda: rewrite({p: [(NODE, rf"\g<1>{new}")] for p in paths}))


def move_msys2_openssl(_, wanted):
    version = re.search(MSYS2_OPENSSL, read(SETUP_WINDOWS))[1]
    new = newest(set(re.findall(MSYS2_OPENSSL, fetch(MSYS2)[1])), "msys2-openssl", wanted)
    if new == version or (not wanted and key(new) < key(version)):
        return None
    plain, new_plain = version.split("-")[0], new.split("-")[0]
    return (version, new, f"https://github.com/openssl/openssl/compare/openssl-{plain}...openssl-{new_plain}",
            lambda: rewrite({SETUP_WINDOWS: [
                (re.escape(f"x86_64-openssl-{version}-any"), f"x86_64-openssl-{new}-any"),
                (re.escape(f"OpenSSL {plain}"), f"OpenSSL {new_plain}")]}))


def movers():
    return {"nim": move_nim, "nim-image": move_nim_image,
            **{name: move_library for name in LIBRARIES},
            **{name: move_package for name in nim_packages()},
            "node": move_node, "actionlint": move_actionlint, "msys2-openssl": move_msys2_openssl}


def outdated():
    """[(name, pinned, new, link, apply)] for everything with a newer release. Not vortex:
    its commit is part of what the stress numbers are compared under, so it moves only on
    purpose."""
    rows = []
    for name, move in movers().items():
        if name != "vortex":
            found = move(name, None)
            if found:
                rows.append((name, *found))
    return rows


# --- are the pins what they are labelled as? -------------------------------------

def releases():
    """name -> (kind, repository, label, pinned value): a "tag" has to point at the commit,
    a "branch" to contain it. GitHub also serves a fork's commits under the name of the
    original, so a commit by itself does not show that it is the project's own."""
    checker = Checker()
    for path in workflow_files():
        for step in mappings(checker.tree(path)):
            if "uses" in step:
                checker.uses(path, step)
    found = {name: ("tag", "/".join(name.split("/")[:2]), label.removeprefix("v"), commit)
             for name, (commit, label) in checker.actions.items()}
    for name, (version, commit, url) in nim_packages().items():
        repository = url.removeprefix("https://github.com/")
        found[name] = ("branch", repository, "main", commit) if name == "vortex" else (
            "tag", repository, version, commit)
    for name, (argument, repository, _) in LIBRARIES.items():
        label, commit = re.search(rf"^# (.*)\.\nARG {argument}=(\S+)", read(H3_IMAGES[0]), re.M).groups()
        released = re.fullmatch(rf"{name} ({VERSION})", label)
        found[name] = ("tag", repository, released[1], commit) if released else (
            "branch", repository, re.match(r"[\w.-]+", label)[0], commit)
    setup, distro = read(SETUP_NIM), read(DISTRO)
    version = re.search(r'NIM_VERSION: "([^"]+)"', setup)[1]
    build = re.search(r"NIM_BUILD: (\S+)", setup)[1]
    found["nim"] = ("tag", "nim-lang/Nim", version, build[-40:])
    for end, text in [(e, setup) for e in NIM_ARCHIVES[SETUP_NIM]] + [("tar.xz", distro)]:
        sha256 = re.search(rf'{re.escape(end)}"\n\s*sha256=([0-9a-f]{{64}})', text) if text is setup \
            else re.search(r'^nim_sha256="([0-9a-f]{64})"', text, re.M)
        name = f"nim-{version}{'-' if text is setup else '.'}{end}"
        found[name] = ("asset", "nim-lang/nightlies", build, sha256[1])
    return found


def releases_at(revision):
    """The same for another commit of this repository; {} if it had no such pins."""
    global ROOT
    result = subprocess.run(["git", "-C", str(ROOT), "archive", revision], capture_output=True)
    if result.returncode:
        raise SystemExit(f"pins: cannot read {revision}: {result.stderr.decode().strip()}")
    here = ROOT
    with tempfile.TemporaryDirectory() as folder:
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
            archive.extractall(folder, filter="data")
        ROOT = Path(folder)
        try:
            return releases()
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            return {}       # an older layout: then all count as changed
        finally:
            ROOT = here


def moved(revision=None):
    """[(name, release, pinned, now)] for the pins that are not what their label says."""
    before = releases_at(revision) if revision else {}
    rows = []
    for name, pin in releases().items():
        if before.get(name) == pin:
            continue
        kind, repository, label, pinned = pin
        if kind == "tag":
            # Dots are literal; status-im tags have a v, others do not.
            now = tags(repository, rf"v?({re.escape(label)})").get(label, "no such tag")
        elif kind == "branch":
            ahead = api(f"repos/{repository}/compare/{label}...{pinned}")["ahead_by"]
            now = f"not on {label}" if ahead else pinned
        else:
            now = next((a["digest"].removeprefix("sha256:") for a in
                        api(f"repos/{repository}/releases/tags/{label}")["assets"] if a["name"] == name),
                       "no such file")
        print(f"pins: {name}: {repository} {label}: {'ok' if now == pinned else now}", file=sys.stderr)
        if now != pinned:
            rows.append((name, f"{repository} {label}", pinned, now))
    return rows


def main(arguments):
    if arguments == ["check"]:
        problems = check()
        for text in problems:
            print(text)
        print(f"pins: {len(problems)} problem(s)" if problems else "pins: consistent")
        return 1 if problems else 0
    if arguments == ["verify"] or (arguments[:2] == ["verify", "--changed"] and len(arguments) == 3):
        # 1 is for a pin that is not its release, 2 for not being able to tell.
        try:
            rows = moved(*arguments[2:])
        except SystemExit as error:
            print(error, file=sys.stderr)
            return 2
        if rows:
            print("These pins are not the commit of the release they name. If upstream did not "
                  "announce it, treat the release as compromised: do not bump to it.\n")
            print("| Pin | Release | Pinned | Now |\n|---|---|---|---|")
            for row in rows:
                print("| {} | {} | `{}` | `{}` |".format(*row))
                print(f"::error::{row[0]}: {row[1]} is {row[3]}, but {row[2]} is pinned", file=sys.stderr)
        return 1 if rows else 0
    if arguments == ["outdated"]:
        rows = outdated()
        if rows:
            print("| Pin | Pinned | Newest | Changes |\n|---|---|---|---|")
            for name, old, new, link, _ in rows:
                print(f"| {name} | `{old}` | `{new}` | [diff]({link}) |")
        return 0
    if arguments == ["bump", "--all"]:
        found = outdated()
        if any(row[0] == "nim" for row in found):   # it sets the image's digest itself
            found = [row for row in found if row[0] != "nim-image"]
    elif arguments[:1] == ["bump"] and len(arguments) in (2, 3):
        name = arguments[1]
        if name not in movers():
            raise SystemExit(f"pins: unknown pin '{name}': one of {', '.join(movers())}")
        row = movers()[name](name, arguments[2] if len(arguments) == 3 else None)
        found = [(name, *row)] if row else []
    else:
        raise SystemExit(__doc__.split("\n\n")[1])
    for name, old, new, link, apply in found:
        apply()
        print(f"{name}: {old} -> {new}   {link}")
    if not found:
        print("pins: nothing to bump")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
