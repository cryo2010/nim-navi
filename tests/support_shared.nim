## Text that a peer's thread leaves for the test. Memory from Nim's heap, `allocShared`
## included, belongs to the thread that asked for it, and with arc and orc freeing it once
## that thread has ended writes to memory that is gone: a crash where a finished thread's
## stack is unmapped at once, as on Windows. So these bytes are the C library's.
import std/strutils
import system/ansi_c

type SharedText* = object
  ## For one thread at a time. All zero is an empty one.
  bytes: ptr UncheckedArray[char]
  len: int

proc add*(t: var SharedText, s: string) =
  if s.len == 0: return
  t.bytes = cast[ptr UncheckedArray[char]](c_realloc(t.bytes, csize_t(t.len + s.len)))
  doAssert t.bytes != nil
  copyMem(addr t.bytes[t.len], unsafeAddr s[0], s.len)
  t.len += s.len

proc take*(t: var SharedText): string =
  ## What was added, as a string of the caller's, and nothing the next time.
  result = newString(t.len)
  if t.len > 0: copyMem(addr result[0], t.bytes, t.len)
  c_free(t.bytes)
  t = default(SharedText)

proc takeHeads*(t: var SharedText): seq[string] =
  ## The same for request heads, each of which ends with an empty line.
  for head in t.take().split("\r\n\r\n"): result.add head & "\r\n\r\n"
  result.setLen(result.len - 1)             # what follows the last one
