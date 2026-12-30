## Shared spec: which Unix socket paths can be dialled. Instantiated by
## test_unix_path*.nim, which define `backendName` and `dial(path)` (connect and hang up).
## Not named `t*`, so the runner does not compile it alone.

when defined(posix):
  import std/[nativesockets, posix]

  const longest = when defined(linux): 107 else: 103

  proc listenAt(path: string): SocketHandle =
    ## Bound with the C struct's own size, which is what the test is about.
    var sa: array[2 + 108, char]
    when defined(linux): cast[ptr uint16](addr sa)[] = AF_UNIX.toInt.uint16
    else:
      sa[0] = chr(2 + path.len)
      sa[1] = chr(AF_UNIX.toInt)
    copyMem(addr sa[2], unsafeAddr path[0], path.len)
    result = createNativeSocket(AF_UNIX.toInt, SOCK_STREAM.toInt, 0)
    doAssert bindSocket(result, cast[ptr SockAddr](addr sa), SockLen(2 + path.len)) == 0,
      osErrorMsg(osLastError())
    doAssert nativesockets.listen(result) == 0

  suite "Unix socket paths, " & backendName:
    test "the longest path the system allows should connect, and one more not":
      let dir = createTempDir("n", "")
      let path = dir / repeat('s', longest - dir.len - 1)
      let listener = listenAt(path)
      dial(path)
      # On chronos this dialled `path`: the last byte was cut off.
      var refusal = ""
      try: dial(path & "x")
      except ValueError as e: refusal = e.msg
      check ("exceeds " & $longest & " bytes") in refusal
      listener.close()
      removeDir(dir)

    test "a path with a NUL should be refused":
      expect ValueError: dial("/tmp/a\0b")

    test "a path that nothing listens on should say so":
      var why = ""
      try: dial("/nonexistent/s")
      except CatchableError as e: why = e.msg
      check "No such file or directory" in why
