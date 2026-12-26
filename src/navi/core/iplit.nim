## IP address literals, for the places that have to tell them from names. Not used by
## navi/js: it needs std/net.

from std/net import IpAddress, IpAddressFamily, parseIpAddress

type IpLiteral* = object
  v6*: bool
  bytes*: array[16, uint8]     ## an IPv4 address in its IPv4-mapped form

proc parseIpLiteral*(s: string, ip: var IpLiteral): bool =
  ## Whether `s` is an IPv4 or IPv6 address, the latter with or without brackets. No
  ## zone index (`fe80::1%en0`), and none of the short IPv4 forms (`127.1`).
  var addr0 = s
  if s.len > 2 and s[0] == '[' and s[^1] == ']':
    addr0 = s[1 ..< s.high]
    if ':' notin addr0: return false
  let parsed = try: parseIpAddress(addr0)
               except ValueError: return false
  ip = IpLiteral(v6: parsed.family == IpAddressFamily.IPv6)
  if ip.v6: ip.bytes = parsed.address_v6
  else:
    ip.bytes[10] = 0xff
    ip.bytes[11] = 0xff
    for i, b in parsed.address_v4: ip.bytes[12 + i] = b
  true
