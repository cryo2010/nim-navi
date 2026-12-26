"""A reader for the shell in workflows, Dockerfiles and scripts, for pins.py: text in,
simple commands out, the same however they are quoted, wrapped, nested or chained. It
runs nothing. What it cannot read raises ValueError, and pins.py reports that."""
import re

# Words that only lead to a command.
LEADING = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "time"}
ASSIGNMENT = re.compile(r"\w+(\[[^]]*\])?\+?=")
OPERATORS = (";;&", ";;", ";&", "&&", "||", "|&", "|", ";", "&")
REDIRECTIONS = ("<<<", "&>>", "&>", ">>", ">&", "<&", ">|", "<>", "<", ">")


class Command:
    """`words` have their quotes removed; a substitution inside one is `$(...)`, and the
    commands in it are listed on their own. `assigned` holds NAME=value prefixes."""

    def __init__(self, words, line, piped, heredoc):
        self.line, self.piped, self.heredoc = line, piped, heredoc
        self.assigned = []
        while words:
            if words[0] in LEADING or (words[0] == "sudo" and words[1:2] and words[1][:1] != "-"):
                words = words[1:]
            elif ASSIGNMENT.match(words[0]):
                self.assigned.append(words[0])
                words = words[1:]
            else:
                break
        self.words = words

    @property
    def text(self):
        return " ".join(f"'{w}'" if not w or re.search(r"\s", w) else w for w in self.words)


class Reader:
    def __init__(self, text, line=1):
        self.text, self.at, self.first = text, 0, line
        self.found, self.heredocs = [], []

    def line(self):
        return self.first + self.text.count("\n", 0, self.at)

    def fail(self, what):
        raise ValueError(f"line {self.line()}: cannot read this shell: {what}")

    def next(self, *tokens):
        return next((t for t in tokens if self.text.startswith(t, self.at)), None)

    def until(self, end, what):
        stop = self.text.find(end, self.at)
        if stop < 0:
            self.fail(f"unclosed {what}")
        taken, self.at = self.text[self.at:stop], stop + len(end)
        return taken

    def commands(self, stop=None):
        """Read up to the unquoted STOP, or the end, adding to self.found."""
        words, piped, start = [], False, None
        cases = []      # for each open `case`: are we in a pattern?
        heredoc = []

        def flush(operator=""):
            nonlocal words, piped, start, heredoc
            if words:
                self.found.append(Command(words, start, piped, heredoc))
            words, start, heredoc = [], None, []
            piped = operator in ("|", "|&")

        while self.at < len(self.text):
            char = self.text[self.at]
            pattern = bool(cases) and cases[-1]
            if char in " \t\r":
                self.at += 1
            elif self.next("\\\n"):
                self.at += 2
            elif char == "#":
                end = self.text.find("\n", self.at)
                self.at = len(self.text) if end < 0 else end
            elif char == "\n":
                self.at += 1
                if not pattern:
                    # A pipe at the end of a line goes on to the next one.
                    flush("|" if piped and not words else "")
                self.read_heredocs()
            elif pattern and char in "(|":
                self.at += 1
            elif char == ")":
                self.at += 1
                if pattern:
                    words, cases[-1] = [], False
                elif stop == ")":
                    flush()
                    return
                else:
                    self.fail("unmatched )")
            elif self.next("<(", ">("):
                self.at += 2
                self.commands(")")
                start = start or self.line()
                words.append("<(...)")
            elif self.next("<<") and not self.next("<<<"):
                heredoc.append(self.heredoc())
            elif self.next(*REDIRECTIONS):
                token = self.next(*REDIRECTIONS)
                if words and words[-1].isdigit() and self.text[self.at - 1].isdigit():
                    token = words.pop() + token
                self.at += len(token.lstrip("0123456789"))
                start = start or self.line()
                words.append(token)
            elif self.next(*OPERATORS):
                operator = self.next(*OPERATORS)
                self.at += len(operator)
                flush(operator)
                if operator.startswith((";;", ";&")):
                    if not cases:
                        self.fail(f"{operator} outside case")
                    cases[-1] = True
            elif char == "(":
                self.at += 1
                if re.match(r"\s*\)", self.text[self.at:]) and len(words) == 1:
                    self.until(")", "(")        # a function's name
                    words = []
                elif self.next("(") and not words:
                    self.at += 1
                    self.arithmetic()
                else:
                    flush()
                    self.commands(")")
            else:
                start = start or self.line()
                words.append(self.word())
                if pattern:
                    if words == ["esac"]:
                        cases.pop()
                elif words[-1] == "[[" and all(w in LEADING for w in words[:-1]):
                    self.condition(words)
                elif words[-1] == "in" and len(words) >= 3 and words[-3] == "case":
                    flush()
                    cases.append(True)
                elif words[-1] == "esac" and cases and all(w in LEADING for w in words[:-1]):
                    cases.pop()
        if stop or cases:
            self.fail(f"unclosed {'case' if cases else '('}")
        flush()

    def condition(self, words):
        """The rest of [[ ... ]], where && || < > ( ) are not operators."""
        while self.at < len(self.text):
            if self.text[self.at] in " \t\n":
                self.at += 1
            elif self.text[self.at] in "&|<>();":
                self.at += 1
            else:
                words.append(self.word())
                if words[-1] == "]]":
                    return
        self.fail("unclosed [[")

    def heredoc(self):
        self.at += 2
        tabs = bool(self.next("-"))
        self.at += tabs
        while self.next(" "):
            self.at += 1
        before = self.at
        delimiter = self.word()
        quoted = self.text[before:self.at] != delimiter
        entry = {"delimiter": delimiter, "tabs": tabs, "quoted": quoted, "body": ""}
        self.heredocs.append(entry)
        return entry

    def read_heredocs(self):
        waiting, self.heredocs = self.heredocs, []
        for entry in waiting:
            start, lines = self.line(), []
            while True:
                if self.at >= len(self.text):
                    self.fail(f"unclosed <<{entry['delimiter']}")
                line, _, _ = self.text[self.at:].partition("\n")
                self.at += len(line) + 1
                if (line.lstrip("\t") if entry["tabs"] else line) == entry["delimiter"]:
                    break
                lines.append(line)
            entry["body"] = "\n".join(lines)
            if not entry["quoted"]:     # its substitutions run
                inner = Reader(entry["body"].replace('"', " ") + '"', start)
                inner.quoted()
                self.found += inner.found
        self.at = min(self.at, len(self.text))

    def word(self):
        word = ""
        while self.at < len(self.text):
            char = self.text[self.at]
            if char in " \t\r\n;&|<>)":
                break
            if char == "(":
                if not re.fullmatch(r"\w+\+?=", word):
                    break
                self.at += 1
                word += self.array()
            elif char == "'":
                self.at += 1
                word += self.until("'", "'")
            elif self.next("$'"):
                self.at += 2
                end = re.compile(r"(?:[^\\']|\\.)*'", re.S).match(self.text, self.at)
                if not end:
                    self.fail("unclosed $'")
                # The escapes could spell anything, so the word keeps them.
                word += "$'" + end[0]
                self.at = end.end()
            elif char == '"' or self.next('$"'):
                self.at += len(self.next('"', '$"'))
                word += self.quoted()
            elif char == "\\":
                word += "" if self.next("\\\n") else self.text[self.at + 1:self.at + 2]
                self.at += 2
            else:
                word += self.expansion() or self.take()
        return word

    def take(self):
        self.at += 1
        return self.text[self.at - 1]

    def quoted(self):
        """The rest of a double-quoted string."""
        word = ""
        while self.at < len(self.text):
            if self.next('"'):
                self.at += 1
                return word
            if self.next("\\"):
                escaped = self.text[self.at + 1:self.at + 2]
                word += "" if escaped == "\n" else escaped if escaped in '"\\$`' else "\\" + escaped
                self.at += 2
            else:
                word += self.expansion() or self.take()
        self.fail('unclosed "')

    def expansion(self):
        """$(...), $((...)), ${...} or `...` if one starts here."""
        if self.next("$(("):
            self.at += 3
            self.arithmetic()
            return "$((...))"
        if self.next("$("):
            self.at += 2
            self.commands(")")
            return "$(...)"
        if self.next("`"):
            self.at += 1
            line = self.line()
            inner = Reader(self.until("`", "`").replace("\\`", "`"), line)
            inner.commands()
            self.found += inner.found
            return "$(...)"
        if self.next("${"):
            self.at += 2
            word = "${"
            while self.at < len(self.text):
                if self.next("}"):
                    self.at += 1
                    return word + "}"
                if self.next("'") and "}" not in word:
                    self.at += 1
                    word += self.until("'", "'")
                elif self.next('"'):
                    self.at += 1
                    word += self.quoted()
                elif self.next("\\"):
                    word += self.text[self.at:self.at + 2]
                    self.at += 2
                else:
                    word += self.expansion() or self.take()
            self.fail("unclosed ${")
        return ""

    def arithmetic(self):
        depth = 2
        while self.at < len(self.text):
            if self.expansion():
                continue
            char = self.take()
            depth += {"(": 1, ")": -1}.get(char, 0)
            if not depth:
                return
        self.fail("unclosed ((")

    def array(self):
        words = []
        while self.at < len(self.text):
            if self.text[self.at] in " \t\r\n":
                self.at += 1
            elif self.next("#"):
                self.until("\n", "array")
            elif self.next(")"):
                self.at += 1
                return " ".join(words)
            elif self.text[self.at] in ";&|<>(":
                self.fail("operator in an array")
            else:
                words.append(self.word())
        self.fail("unclosed array")


def commands(text, line=1):
    reader = Reader(text, line)
    reader.commands()
    return reader.found


def dockerfile(text):
    """[(line, INSTRUCTION, flags, rest)]. Raises ValueError for the forms that would need
    a second reader: a heredoc, a JSON-form RUN, another escape character."""
    joined, start, found = "", 0, []
    for number, line in enumerate(text.splitlines(), 1):
        directive = re.match(r"\s*#\s*(syntax|escape|check)\s*=", line, re.I)
        if directive and not found and not joined:
            raise ValueError(f"line {number}: `# {directive[1]}=` changes what builds the file")
        if line.lstrip().startswith("#") or not line.strip():
            continue
        start = start if joined else number
        if line.rstrip().endswith("\\"):
            joined += line.rstrip()[:-1] + " "
            continue
        joined, line = "", joined + line
        name, _, rest = line.strip().partition(" ")
        if "\t" in name:
            name, _, rest = line.strip().partition("\t")
        flags = []
        while rest.lstrip().startswith("--"):
            flag, _, rest = rest.lstrip().partition(" ")
            flags.append(flag)
        rest = rest.strip()
        if name.upper() in ("RUN", "COPY", "ADD") and "<<" in rest:
            raise ValueError(f"line {start}: a heredoc: use a script or `&&`")
        if name.upper() == "RUN" and rest.startswith("["):
            raise ValueError(f"line {start}: use the shell form of RUN")
        found.append((start, name.upper(), flags, rest))
    if joined:
        raise ValueError(f"line {start}: the last line is continued")
    return found
