"""Which commands may run in CI, in the Docker images and in the repository's scripts, for
pins.py. These are lists of what is allowed, so a new way to spell a download is refused
like any other command that nobody has looked at. Add to a list only what fetches
nothing, or fetches something fixed.

`run:` blocks and Dockerfiles: every command has to be listed. Scripts (*.sh): every
command that names a program that can fetch has to be listed."""
import re

import shell

FETCHERS = re.compile(
    r"(.*/bin/)?(curl|wget2?|aria2c|git|gh|pip[\d.]*|pipx|uvx?|conda|npm|npx|yarn|pnpm|corepack|"
    r"cargo|rustup|go|gem|nimble|choosenim|docker|podman|apt|apt-get|dnf|yum|apk|brew|"
    r"pacman|scp|ssh|sftp|rsync|ftp|nc|ncat)")
SHELLS = re.compile(r"(.*/)?(ba|da|z|k|a)?sh")

# Fetch nothing by themselves. `nim` and `checkmate` build this repository.
LOCAL = set("""
    [ autoreconf ./configure ./Configure break case cat cd checkmate continue cp cut cygpath
    done echo esac exit false fi for grep gzip head make mkdir nim nproc openssl printf read
    rm set sleep tail tar tee test true wc }
""".split())

NAMES = r"( [a-z0-9][a-z0-9.+@-]*)+"     # packages by name: no path, no URL, no other tap
WORDS = r"( (?!-c\b)[\w./=:,-]+)*"
SYSTEM_PACKAGES = (
    r"apt-get update( -qq)?",
    r"apt-get install( -y| -qq| --no-install-recommends)+" + NAMES,
    r"dnf install( -y| -q)+" + NAMES,
    r"apk add -q" + NAMES,
    r"brew install" + NAMES,
    r"brew --prefix [a-z0-9@.]+",
)

# In `run:` blocks and RUN instructions. The groups `script`, `python`, `image`,
# `compose`, `dockerfile` and `commit` are looked at further by pins.py.
CI_FORMS = SYSTEM_PACKAGES + (
    r"(sh|bash) (?P<script>[\w./-]+\.sh)( .*)?",
    r"python3 (?P<python>[\w./-]+\.py)( .*)?",
    r"python3 -c 'import yaml'",
    r"node [\w./-]+\.js",
    r"node -e 'process\.exit\(typeof WebSocket === \"function\" \? 0 : 1\)'",
    r"pip3? install( --no-cache-dir| --break-system-packages)*( -r [\w./-]*requirements\.txt)+",
    r"cargo build --release --locked",
    r"npm ci --ignore-scripts",     # package-lock.json: exact versions with hashes, and no install scripts
    r"npm run build",               # the documentation site (docs/package.json)
    r"git init -q /src/\w+",
    r"git fetch --depth 1 https://github\.com/[\w.-]+/[\w.-]+ \$(?P<commit>\w+)",
    r"git checkout -q FETCH_HEAD",
    r"git submodule update --init --recursive --depth 1",      # the parent commit names them
    r"docker build( (--add-host|-t|--target) \S+| -f (?P<dockerfile>\S+))+ [\w./$-]+",
    r"docker run --rm( (-e|-v|-w|--entrypoint) \S+)* (?P<image>[^\s-]\S*)(?P<inside>" + WORDS + ")",
    r"docker compose -f (?P<compose>\S+) (up|down)( --[\w-]+| client)*",
    r"docker save navi-[\w-]+",
    r"docker load < /tmp/[\w.-]+",
    r"gh cache list --key \$KEY --ref refs/heads/main --limit 1000 --json key --jq \.\[\]\.key",
    r"gh api( --paginate)? repos/\$REPO/pulls/\$PR(/files\?per_page=100)? --jq '[^']*'( > ignored\.txt)?",
)

# In *.sh files.
SCRIPT_FORMS = SYSTEM_PACKAGES + (
    r"command -v [\w-]+",
    # A readiness probe: what it answers is thrown away.
    r"curl( -[skfS]+| --max-time \d+| -w \S+)* [^\s-]\S* -o /dev/null",
    r"curl( -[skfS]+| --max-time \d+| -w \S+)* -o /dev/null( -[skfS]+| --max-time \d+| -w \S+)*"
    r" https?://[$\w:./]+",
    r"curl( -[skfS]+| --max-time \d+| -w \S+)* -o /dev/null( -w \S+)* \$url[\w/]*",
    r"curl( -[skfS]+| --max-time \d+)* [$\w]+://[$\w:./]+ > /dev/null",
    r"docker compose -f \$here/docker-compose\.yml",
    r"go build -o \S+ \.",          # no dependencies: neither go.mod has a require
    r"git -C \$root ls-files -z > \S+",
    r"nimble path \w+",
)

# One of a kind, by file.
EXACT = {
    ".github/actions/setup-nim/action.yml": {
        # Checked against a SHA-256: pins.py runs this script to see that it is.
        "curl -fsSL --connect-timeout 20 --max-time 180 -o $file $url",
        "$(...)/System32/tar.exe -xf $file",
        "$bin/nim -v",
        "$bin/nimble -v",
    },
    "tests/fuzz/issues.sh": {
        "gh api --paginate repos/$GH_REPO/actions/runs/$RUN_ID/attempts/$RUN_ATTEMPT/jobs?per_page=100 "
        "--jq '.jobs[] | select(.conclusion // \"success\" | IN(\"success\", \"skipped\", \"neutral\") | not)' "
        "> $work/jobs",
        "gh api --allow-escape-sequences repos/$GH_REPO/actions/jobs/$id/logs > $work/log",
        "gh issue list --state open --limit 1000 --json number,title,author "
        "--jq '[.[] | select(.title == \"$title\" and .author.login == \"app/github-actions\") | .number] | max // empty'",
        "gh issue comment $number --body-file $work/body",
        "gh issue create --title $title --body-file $work/body",
    },
    "tests/packaging/distro_smoke.sh": {
        "curl -fsSL --retry 5 --retry-connrefused -o $work/nim.tar.xz https://github.com/"
        "nim-lang/nightlies/releases/download/$nim_build/nim-$nim_version.tar.xz",
    },
    "tests/packaging/nimble_deps.sh": {
        "git -C $3 init -q",
        "git -C $3 fetch -q --depth 1 $1 $2",
        "git -C $3 -c core.autocrlf=false -c advice.detachedHead=false checkout -q $2",
        "git -C $work/$1 -c core.autocrlf=false submodule --quiet update --init --recursive --depth 1",
        "nimble install -y --offline $toolchain ${named_dir:+--nimbleDir:$dir}",
    },
    "tests/packaging/installed_build.sh": {
        "nimble install -y --offline ${toolchain[@]+${toolchain[@]}} --nimbleDir:$nb",
    },
    "tests/packaging/pins_issue.sh": {
        "gh issue list --state all --limit 1000 --json number,title,state,body,author "
        "--jq '[.[] | select(.title == \"$title\" and .author.login == \"app/github-actions\")] | max_by(.number) // empty'",
        "gh issue edit $number --body $body",
        "gh issue edit $number --body $nothing",
        "gh issue close $number",
        "gh issue create --title $title --body $body",
    },
    "tests/stress/run.sh": {
        "curl -s --max-time 2 http://$host:$hport/health",      # read by grep
    },
}

# The lines a PowerShell step may have (setup-navi-windows), continuations joined.
POWERSHELL = [
    r"\$ErrorActionPreference = 'Stop'",
    r"C:\\msys64\\usr\\bin\\pacman -Sy --noconfirm --needed( mingw-w64-x86_64-[a-z0-9-]+)+",
    r"C:\\msys64\\usr\\bin\\pacman -U --noconfirm --needed "
    r"https://repo\.msys2\.org/mingw/mingw64/mingw-w64-x86_64-openssl-3\.\d+\.\d+-\d+-any\.pkg\.tar\.zst",
    r'if \(\$LASTEXITCODE -ne 0\) \{ throw "[^"`]*" \}',
    r"New-Item -ItemType Directory -Force C:\\navi-runtime \| Out-Null",
    r"foreach \(\$dll in ('\w[\w-]*',?\s*)+\) \{",
    r'Copy-Item "C:\\msys64\\mingw64\\bin\\\$dll\.dll" C:\\navi-runtime',
    r"Copy-Item C:\\msys64\\mingw64\\etc\\ssl\\certs\\ca-bundle\.crt C:\\navi-runtime\\cacert\.pem",
    r'"C:\\navi-runtime" \| Out-File -FilePath \$env:GITHUB_PATH -Append -Encoding utf8',
    r"\}",
]

ADVICE = [
    (r"nimble\b", "nimble exits 0 when it installed nothing: use tests/packaging/nimble_deps.sh"),
    (r"git (.* )?clone\b", "git clone takes a branch or tag: fetch a commit"),
    (r"git (.* )?fetch\b", "fetch a full commit hash held in an ARG, from https://github.com"),
    (r"(python3? -m )?pip[\d.]* ", "pip may install only from a locked requirements.txt"),
]


def fetchers(words):
    return [part for word in words for part in word.split() if FETCHERS.fullmatch(part)]


def quiet(text):
    """TEXT without the redirections that only drop error messages."""
    return re.sub(r"( 2> /dev/null| 2>& 1)+$", "", text)


def refused(command):
    advice = next((a for p, a in ADVICE if re.search(rf"(^|\s|'){p}", command.text)),
                  "add it to tests/packaging/policy.py if what it fetches is pinned, or it fetches nothing")
    return f"`{command.text[:120]}` is not an allowed command: {advice}"


def ci_command(command, path):
    """(problem or None, match of the form it has or None)"""
    if not command.words:
        return None, None
    text = quiet(command.text)
    if command.heredoc:
        return f"`{text[:80]}` reads a heredoc: put it in a script", None
    if command.words[0] in LOCAL or text in EXACT.get(path, ()):
        return None, None
    for form in CI_FORMS:
        match = re.fullmatch(form, text)
        if match:
            inside = match.groupdict().get("inside")
            if inside and fetchers(inside.split()):
                break
            return None, match
    return refused(command), None


def script_command(command, path):
    """problem or None, for a command in a .sh file."""
    text = quiet(command.text)
    # A command kept in a variable: compose="docker compose -f ...".
    for assigned in command.assigned:
        value = assigned.split("=", 1)[1]
        if fetchers(value.split()[:1]) and not any(re.fullmatch(f, value) for f in SCRIPT_FORMS):
            return f"`{assigned[:120]}` holds a command that is not allowed"
    if not command.words:
        return None
    name = command.words[0].rpartition("/")[2]
    rest = [w for w in command.words if not re.match(r"\d?[<>&]", w)]
    if name == "eval":
        return "eval: what it runs cannot be checked"
    if name == "exec":
        rest = rest[1:]
    if rest and SHELLS.fullmatch(rest[0]):
        arguments = [w for w in rest[1:] if not w.startswith("-")]
        if any(re.fullmatch(r"-\w*c\w*", w) for w in rest[1:]):
            if not arguments or "$(...)" in arguments[0]:
                return f"`{text[:80]}` runs text it is given"
            return next(filter(None, (script_command(c, path) for c in shell.commands(arguments[0]))), None)
        if command.heredoc:
            return next(filter(None, (script_command(c, path) for entry in command.heredoc
                                      for c in shell.commands(entry["body"]))), None)
        if not arguments or arguments[0] == "<(...)":
            return f"`{text[:80]}` runs text it is given"
    if name in (".", "source") and rest[1:2] == ["<(...)"]:
        return f"`{text[:80]}` runs text it is given"
    if not fetchers(command.words):
        return None
    # Text for a person. (A bare shell at the end of a pipe is refused above.)
    if name in ("echo", "printf", "die", "abort", "want_lang"):
        return None
    if text in EXACT.get(path, ()) or any(
            re.fullmatch(f, re.sub(r" > /dev/null$", "", text)) or re.fullmatch(f, text)
            for f in SCRIPT_FORMS):
        return None
    return refused(command)


def powershell(text):
    """A problem for each line of a PowerShell step that is not listed."""
    # A line goes on after ` and inside foreach's list.
    joined = re.sub(r"`\n\s*|(?<=,)\n\s*", " ", text)
    for line in joined.splitlines():
        line = re.sub(r"\s+", " ", line.strip())
        if line and not line.startswith("#") and not any(re.fullmatch(p, line) for p in POWERSHELL):
            yield f"`{line[:120]}` is not an allowed PowerShell line: see tests/packaging/policy.py"
