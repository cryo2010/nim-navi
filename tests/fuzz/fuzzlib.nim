## Shared glue for the fuzz targets, with three build modes:
##
## - standalone (default): a portable driver that replays input files (or directories of
##   them, or stdin) through the target. Builds with any C compiler, runs in PR CI, and
##   pairs with ASan/UBSan.
## - libFuzzer (`-d:libfuzzer`): exports LLVMFuzzerTestOneInput for coverage-guided
##   fuzzing (Linux, where clang ships the runtime).
## - `nim js`: replays the files or directories named in the arguments under Node. navi/js
##   shares parsers with the native clients, but there `int` has 32 bits.
##
## Each target `include`s this and calls `fuzzMain:` with a body that uses the injected
## `input` string. The body has to catch what navi documents for malformed input, by type.
## Anything else that escapes is a finding: a Defect, a sanitizer report, a hang, and an
## exception of another type too.

when not defined(js): import std/os

type Cursor* = object
  ## Reads the fuzz input as a script.
  data*: string
  pos*: int

proc done*(c: Cursor): bool = c.pos >= c.data.len

proc nextByte*(c: var Cursor): int =
  ## Next input byte, or 0 once exhausted, so that even a short input makes a complete
  ## sequence (libFuzzer grows it to reach new structure).
  if c.pos < c.data.len:
    result = int(uint8(c.data[c.pos])); inc c.pos

proc chance*(c: var Cursor, oneIn: int): bool = (c.nextByte mod oneIn) == 0

proc nextBytes*(c: var Cursor, n: int): string =
  ## The next `n` input bytes, or as many as are left.
  let n = min(n, c.data.len - c.pos)
  result = c.data.substr(c.pos, c.pos + n - 1)
  c.pos += n

proc nextPart*(c: var Cursor): string =
  ## The input up to the next 0xFF, which is skipped. For text formats: unlike a length, the
  ## mark moves along when the fuzzer inserts or drops bytes.
  let start = c.pos
  while c.pos < c.data.len and c.data[c.pos] != '\xFF': inc c.pos
  result = c.data.substr(start, c.pos - 1)
  inc c.pos

proc strictUtf8*(s: string): bool =
  ## Whether `s` is UTF-8, by the table of RFC 3629 4. (`validateUtf8` lets overlong forms
  ## and surrogates through. Scalars only: js would copy a tuple, a set or a slice.)
  var i = 0
  while i < s.len:
    let lead = s[i]
    inc i
    if lead < '\x80': continue
    let more = if lead in '\xC2' .. '\xDF': 1
               elif lead in '\xE0' .. '\xEF': 2
               elif lead in '\xF0' .. '\xF4': 3
               else: return false
    if i + more > s.len: return false
    let second = s[i]
    if (lead == '\xE0' and second < '\xA0') or (lead == '\xED' and second > '\x9F') or
       (lead == '\xF0' and second < '\x90') or (lead == '\xF4' and second > '\x8F'): return false
    for k in i ..< i + more:
      if s[k] notin '\x80' .. '\xBF': return false
    i += more
  true

proc sliceLen(seed: var uint32): int =
  ## Mostly a few bytes, sometimes many: a bug at a split needs the cut in the right place.
  seed = seed * 1664525'u32 + 1013904223'u32
  let r = int(seed shr 16)
  case r and 3
  of 0: 1
  of 1: 1 + (r shr 2) mod 4
  of 2: 1 + (r shr 2) mod 32
  else: 1 + r shr 2             # up to 16 KiB, what one read brings

iterator slices*(data: string, seed: int): string =
  ## `data` in pieces, whose sizes follow from `seed`.
  var state = uint32(seed) + 1
  var i = 0
  while i < data.len:
    let n = min(sliceLen(state), data.len - i)
    yield data.substr(i, i + n - 1)
    i += n

proc splitSeed*(data: string): int =
  ## A seed for `slices` that depends on all of the input, so that every mutation of it
  ## cuts elsewhere, without taking bytes from the format under test.
  var h = 2166136261'u32
  for c in data: h = (h xor uint32(uint8(c))) * 16777619'u32
  int(h and 0x7fffffff'u32)

template fuzzMain*(body: untyped) =
  proc runBody(fuzzInput: string) =
    let input {.inject.} = fuzzInput
    body

  proc runOne(fuzzInput: string) =
    # libFuzzer does not notice an escaping CatchableError: it unwinds silently across the
    # C callback. A failed doAssert ends the process.
    try: runBody(fuzzInput)
    except CatchableError as e:
      doAssert false, "undocumented " & $e.name & ": " & e.msg & "\n" & e.getStackTrace

  when defined(js):
    proc readInputs(): seq[(cstring, seq[int])] {.importjs: """(() => {
      const fs = require("fs"), path = require("path"), found = [];
      const walk = (p) => {
        if (fs.statSync(p).isDirectory())
          for (const f of fs.readdirSync(p).sort()) walk(path.join(p, f));
        else found.push({Field0: p, Field1: Array.from(fs.readFileSync(p))});
      };
      process.argv.slice(2).forEach(walk);
      return found;
    })()""".}

    proc main =
      var runs = 0
      for (path, bytes) in readInputs():
        var s = newString(bytes.len)
        for i, b in bytes: s[i] = char(b)
        try: runOne(s)
        except Defect as e:
          echo "failed on ", path, ": ", e.msg
          raise
        inc runs
      echo "replayed ", runs, " inputs"
      doAssert runs > 0
    main()
  elif defined(libfuzzer):
    proc NimMain() {.importc.}

    proc fuzzInitialize(argc: ptr cint, argv: ptr ptr ptr cchar): cint
        {.exportc: "LLVMFuzzerInitialize", cdecl, used.} =
      NimMain()  # libFuzzer owns main; initialise Nim's runtime here
      0

    proc fuzzTestOneInput(data: ptr UncheckedArray[byte], len: csize_t): cint
        {.exportc: "LLVMFuzzerTestOneInput", cdecl, used.} =
      var s = newString(len.int)
      if len > 0:
        copyMem(addr s[0], data, len.int)
      runOne(s)
      0
  else:
    proc alarm(seconds: cuint): cuint {.importc, header: "<unistd.h>".}

    proc main =
      let current = getEnv("NAVI_FUZZ_CURRENT")
      var runs = 0
      proc run(path: string) =
        # Nothing runs after a Defect (--panics:on) or a sanitizer report, so run.sh learns
        # from this file which input it was.
        if current.len > 0: writeFile(current, path)
        discard alarm(30)                      # libFuzzer's -timeout is not there to help
        runOne(readFile(path))
        discard alarm(0)
        inc runs
      if paramCount() == 0:
        runOne(readAll(stdin))
        inc runs
      for i in 1 .. paramCount():
        let p = paramStr(i)
        if dirExists(p):
          for f in walkDirRec(p): run(f)
        elif fileExists(p): run(p)
        else: quit("no such input: " & p, 2)
      echo "replayed ", runs, " inputs"
      if runs == 0: quit(2)
    main()
