## Fuzz target: the replies of a proxy, HTTP CONNECT and SOCKS5.
##
## The drivers run over a scripted socket. When one says that the tunnel stands, it must have
## read exactly the reply: a byte too many is missing from the TLS handshake that follows, a
## byte too few would be taken for a part of it.
import std/[base64, net, options, strutils]
import navi/backend/tunnel
import navi/core/[headers, socks]
include ./fuzzlib

type Conn = ref object
  input, sent: string
  pos: int
  state: uint32

template await(x: untyped): untyped = x
proc sockWrite(c: Conn, data: string) = c.sent.add data
proc sockReadSome(c: Conn, most: int): string =
  result = c.input.substr(c.pos, c.pos + min(sliceLen(c.state), most) - 1)
  c.pos += result.len
proc sockReadExactly(c: Conn, n: int): string =
  if c.pos + n > c.input.len: raise newException(IOError, "closed")
  result = c.input.substr(c.pos, c.pos + n - 1)
  c.pos += n

proc connectEnd(reply: string): int =
  ## Where the reply ends that opens the tunnel, or -1 if none does.
  var start = 0
  while true:
    let stop = reply.find("\r\n\r\n", start)
    if stop < 0: return -1
    let line = reply[start ..< reply.find("\r\n", start)]
    let status = try: parseStatusLine(line).status
                 except ValueError: return -1
    start = stop + 4
    if status in 200 .. 299: return start
    if status notin 100 .. 199 or status == 101: return -1

proc socksEnd(reply: string, hasAuth: bool): int =
  ## The same by RFC 1928 and RFC 1929.
  proc at(i: int): int = (if i < reply.len: int(uint8(reply[i])) else: -1)
  if at(0) != 5: return -1
  result = 2
  if at(1) == 2 and hasAuth:
    if at(2) != 1 or at(3) != 0: return -1
    result = 4
  elif at(1) != 0: return -1
  if at(result) != 5 or at(result + 1) != 0: return -1
  result += (case at(result + 3)
             of 1: 10
             of 4: 22
             of 3: 7 + at(result + 4)
             else: return -1)
  if result > reply.len: result = -1

fuzzMain:
  var cur = Cursor(data: input)
  let opts = cur.nextByte
  var user, pass = ""
  var host = "x.test"
  if (opts and 2) != 0: user = cur.nextPart
  if (opts and 4) != 0: pass = cur.nextPart
  if (opts and 8) != 0: host = cur.nextPart
  let conn = Conn(input: input.substr(cur.pos), state: uint32(splitSeed(input)))
  var open = false
  if (opts and 1) == 0 and (opts and 0xF0) == 0x50:
    # A head without end.
    let flood = Conn(input: "HTTP/1.1 200 OK\r\nX: " & "x".repeat(64 * 1024) & "\r\n\r\n", state: 7)
    try:
      proxyConnectDriver(flood, "x.test", 443, "", "")
      doAssert false, "a head without a limit"
    except ValueError, IOError: discard
    doAssert flood.pos <= 20 * 1024
  if (opts and 1) == 0:
    try:
      proxyConnectDriver(conn, host, 443, user, pass)
      open = true
    except ValueError, IOError: discard
    if open:
      doAssert conn.pos == conn.input.connectEnd, "read " & $conn.pos & " of " &
        $conn.input.connectEnd
    elif conn.input.connectEnd == conn.input.len and conn.input.len < 16_000:
      doAssert hasCtlChars(host), "refused a good reply"
    if conn.sent.len > 0:
      let target = (if ':' in host: "[" & host & "]" else: host) & ":443"
      var want = "CONNECT " & target & " HTTP/1.1\r\nHost: " & target & "\r\n"
      if user.len > 0 or pass.len > 0:
        want.add "Proxy-Authorization: Basic " & encode(user & ":" & pass) & "\r\n"
      doAssert conn.sent == want & "\r\n"
      doAssert conn.sent.count('\n') == 3 + ord(user.len > 0 or pass.len > 0), "injected"
      doAssert conn.sent.count('\r') == conn.sent.count('\n') and '\0' notin conn.sent
  else:
    let hasAuth = user.len > 0 or pass.len > 0
    try:
      socksConnectDriver(conn, host, 443, user, pass)
      open = true
    except ValueError, IOError, SocksError: discard
    # What the proxy gets, byte by byte (RFC 1928 3 and 4, RFC 1929 2).
    proc sized(s: string): string = char(s.len) & s
    var want = if hasAuth: "\x05\x02\x00\x02" else: "\x05\x01\x00"
    if conn.sent.len > want.len or open:
      doAssert conn.input.len >= 2
      if conn.input[1] == '\x02':
        doAssert user.len <= 255 and pass.len <= 255, "a length that wraps"
        want.add "\x01" & user.sized & pass.sized
      if conn.sent.len > want.len or open:
        doAssert host.len in 1 .. 255, "a length that wraps"
        want.add "\x05\x01\x00"
        # (An IPv6 address may come with its brackets.)
        let bare = if host.startsWith('[') and host.endsWith(']') and ':' in host:
                     host[1 .. ^2]
                   else: host
        let ip = try: some(parseIpAddress(bare))
                 except ValueError: none(IpAddress)
        if ip.isNone: want.add "\x03" & host.sized
        elif ip.get.family == IpAddressFamily.IPv4:
          want.add '\x01'
          for b in ip.get.address_v4: want.add char(b)
        else:
          want.add '\x04'
          for b in ip.get.address_v6: want.add char(b)
        want.add "\x01\xBB"
    doAssert conn.sent == want, "sent " & conn.sent.escape & ", not " & want.escape
    let stop = conn.input.socksEnd(hasAuth)
    if open: doAssert conn.pos == stop, "read " & $conn.pos & " of " & $stop
    elif user.len <= 255 and pass.len <= 255 and host.len in 1 .. 255:
      doAssert stop < 0, "refused a good reply"
  doAssert printableLine(input).len <= 203 and
    not printableLine(input).contains({'\0' .. '\x1F', '\x7F'})
