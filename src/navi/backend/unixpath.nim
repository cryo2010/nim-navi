## The address of a Unix domain socket, for all three native backends.

when defined(posix):
  import std/[nativesockets, posix]

  # Not `sizeof(Sockaddr_un.sun_path)`: std/posix declares it a byte short on Linux.
  var pathSize {.importc: "sizeof(((struct sockaddr_un*)0)->sun_path)",
                 header: "<sys/un.h>", nodecl.}: csize_t

proc checkUnixPath*(path: string) =
  ## Raise `ValueError` for a path that the system could not dial, or only cut short: up
  ## to 107 bytes on Linux, 103 on macOS and the BSDs.
  when defined(posix):
    let longest = pathSize.int - 1
    if path.len > longest:
      raise newException(ValueError,
        "navi: Unix socket path exceeds " & $longest & " bytes: " & path)
    if '\0' in path:
      raise newException(ValueError, "navi: a Unix socket path cannot contain NUL")
  else:
    raise newException(ValueError,
      "navi: Unix domain sockets are only supported on POSIX")

when defined(posix):
  proc unixAddr*(path: string): Sockaddr_un =
    checkUnixPath(path)
    result.sun_family = TSa_Family(toInt(nativesockets.AF_UNIX))
    if path.len > 0: copyMem(addr result.sun_path, unsafeAddr path[0], path.len)
