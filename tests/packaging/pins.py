#!/usr/bin/env python3
"""Keep the pinned inputs of CI and the Docker images consistent, and move them.

    python3 tests/packaging/pins.py check             no network; CI runs it on every PR
    python3 tests/packaging/pins.py outdated          report newer releases, as Markdown
    python3 tests/packaging/pins.py bump NAME [VERSION]   rewrite one pin everywhere
    python3 tests/packaging/pins.py bump --all        ... or everything `outdated` lists

Dependabot (.github/dependabot.yml) moves what it understands: actions, base images and
Python packages. This moves the rest: the Nim build, the Nim packages, the HTTP/3
toolchain, actionlint and MSYS2's OpenSSL. `outdated` and `bump` need git and an
authenticated `gh`. Neither installs or runs anything they look up: review the diff the
report links to, then let the PR's CI judge the bump.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEPS = "tests/packaging/nimble_deps.sh"
SETUP_NIM = ".github/actions/setup-nim/action.yml"
SETUP_WINDOWS = ".github/actions/setup-navi-windows/action.yml"
DISTRO = "tests/packaging/distro_smoke.sh"
CI = ".github/workflows/ci.yml"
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
    """Repo-relative paths under the directories that hold pins."""
    skip = {"nimcache", "target", "node_modules", "corpus", "__pycache__"}
    found = []
    for top in (".github", "demos", "tests", "examples"):
        for folder, folders, names in os.walk(ROOT / top):
            folders[:] = sorted(d for d in folders if d not in skip)
            for name in sorted(names):
                if any(re.fullmatch(p, name) for p in patterns):
                    found.append((Path(folder) / name).relative_to(ROOT).as_posix())
    return found


def dockerfiles():
    return files(r".*Dockerfile.*")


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

def check():
    problems = []

    def problem(path, line, text):
        problems.append(f"{path}:{line}: {text}" if line else f"{path}: {text}")

    for name, places in repeated_pins().items():
        if len({value for _, value in places}) != 1 or places[0][1] is None:
            listing = "".join(f"\n    {path}: {value or 'not found'}" for path, value in places)
            problems.append(f"{name} differs between files:{listing}")

    for name, (version, commit, url) in nim_packages().items():
        if not (re.fullmatch(VERSION, version) and re.fullmatch(SHA, commit)
                and url.startswith("https://github.com/")):
            problem(DEPS, 0, f"{name} needs a version, a full commit hash and a GitHub URL")

    # Actions: a tag can be moved to other code, a commit cannot.
    actions = {}
    for path in workflow_files():
        text = read(path)
        for number, line in enumerate(text.splitlines(), 1):
            used = re.match(r"\s*(?:- )?uses:\s*(.*?)\s*$", line)
            if not used or used[1].startswith("./"):
                continue
            pinned = re.fullmatch(rf"([\w.-]+/[\w./-]+)@({SHA}) # (v{VERSION})", used[1])
            if not pinned:
                problem(path, number, f"`uses: {used[1]}` must be owner/repo@<commit> # vX.Y.Z")
                continue
            first = actions.setdefault(pinned[1], pinned.group(2, 3))
            if first != pinned.group(2, 3):
                problem(path, number, f"{pinned[1]} is pinned to {first[1]} elsewhere")
            if pinned[1] == "actions/checkout":
                step = re.split(r"\n\s*- ", "\n".join(text.splitlines()[number:]))[0]
                if not re.search(r"^\s*persist-credentials: false$", step, re.M):
                    problem(path, number, "checkout without persist-credentials: false")
        if path.startswith(".github/workflows/") and not re.search(r"^permissions:", text, re.M):
            problem(path, 0, "no top-level `permissions:`, so its jobs get the default token")

    # Base images. The two groups are separate because Dependabot moves them in separate
    # pull requests, neither of which could pass a comparison between them.
    def image(path, number, reference, seen):
        parts = re.fullmatch(rf"([\w./-]+):([\w.-]+)@({DIGEST})", reference)
        if not parts:
            problem(path, number, f"image {reference} must be name:tag@sha256:<digest>")
        elif seen.setdefault(parts[1], reference) != reference:
            problem(path, number, f"{reference} is {seen[parts[1]]} elsewhere")

    seen = {}
    for path in dockerfiles():
        stages = {"scratch"}
        for number, line in code(read(path)):
            base = re.match(r"\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
            if base:
                if base[1] not in stages:
                    image(path, number, base[1], seen)
                stages.add(base[2])
            copied = re.search(r"--from=([^\s,]+)", line)
            if copied and copied[1] not in stages:
                problem(path, number, f"--from={copied[1]}: Dependabot only sees FROM lines; "
                                      "name it as a stage")
    seen = {}
    for path in compose_files():
        for number, line in code(read(path)):
            used = re.match(r"\s*image:\s*(\S+)", line)
            if used:
                image(path, number, used[1], seen)

    # Unpinned downloads. The two scripts are the ones that wrap nimble.
    command = r"(?:^|[;&|({]|\b(?:RUN|run:|then|do|else|sudo)\s)\s*(?:\w+=\S*\s+)*"
    wrappers = {DEPS, "tests/packaging/installed_build.sh"}
    for path in dockerfiles() + workflow_files() + files(r".*\.sh"):
        for number, line in code(read(path)):
            if re.search(rf"{command}nimble\s+(-\S+\s+)*install\b", line) and path not in wrappers:
                problem(path, number, "nimble exits 0 when it installed nothing: "
                                      "use tests/packaging/nimble_deps.sh")
            if re.search(r"\b(curl|wget)\b[^;&]*\|\s*(sudo\s+(-\S+\s+)*)?(/\S+/)?(ba|da|z)?sh\b", line):
                problem(path, number, "pipes a download into a shell")
            if re.search(r"\bgit\b[^;&|]*\bclone\b", line):
                problem(path, number, "git clone takes a branch or tag: fetch a commit")
            if re.search(rf"{command}(python3? -m )?pip3?\s+install\b", line) \
                    and "requirements.txt" not in line:
                problem(path, number, "pip install without a locked requirements.txt")

    for path in files(r"requirements.*\.txt"):
        for number, line in code(read(path)):
            if line.strip() and not re.match(r"[\w.\[\],-]+==\S+(\s*;.*?)?\s+--hash=sha256:", line):
                problem(path, number, "not locked by version and hash: regenerate it from "
                                      "requirements.in (see TESTING.md)")

    # A directory Dependabot is not told about is never updated.
    listed = read(DEPENDABOT) if (ROOT / DEPENDABOT).exists() else ""
    blocks = {m[1]: m[2] for m in re.finditer(
        r"- package-ecosystem: (\S+)\n(.*?)(?=\n  - package-ecosystem|\Z)", listed, re.S)}
    for ecosystem, paths in {
        "docker": dockerfiles(), "docker-compose": [
            f for f in compose_files() if re.search(r"^\s*image:", read(f), re.M)],
        "pip": files(r"requirements.*\.txt"),
    }.items():
        for folder in sorted({"/" + os.path.dirname(f) for f in paths}):
            if not re.search(rf"^\s*- {re.escape(folder)}$", blocks.get(ecosystem, ""), re.M):
                problem(DEPENDABOT, 0, f"{ecosystem} does not list {folder}")
    return problems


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
            "actionlint": move_actionlint, "msys2-openssl": move_msys2_openssl}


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


def main(arguments):
    if arguments == ["check"]:
        problems = check()
        for text in problems:
            print(text)
        print(f"pins: {len(problems)} problem(s)" if problems else "pins: consistent")
        return 1 if problems else 0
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
