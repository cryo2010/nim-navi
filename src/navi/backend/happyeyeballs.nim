## Happy Eyeballs (RFC 8305) address helpers shared by the connecting backends.
##
## The address resolution and family interleaving are framework-agnostic (plain
## numeric-address strings), so the sync, asyncdispatch, and chronos backends
## share them; each backend then races the attempts with its own connect
## primitive (blocking select, async fd, or chronos transport).

import std/nativesockets

const heAttemptDelayMs* = 250   ## RFC 8305 Connection Attempt Delay
const heMaxAddresses* = 16
  ## How many of a host's addresses are tried. Each attempt costs a socket (over h3 also
  ## a TLS session and a burst of 1200-byte datagrams), and an origin picks the addresses,
  ## through DNS and Alt-Svc. Without a limit it could make a client run out of
  ## descriptors or send traffic to a thousand hosts of its choice. Families alternate,
  ## so both are among the first ones.

proc interleaveFamilies*(ips: seq[string]): seq[string] =
  ## Alternate address families (RFC 8305 §4) so a down family (e.g. every IPv6
  ## address) is not exhausted before the other is tried. Leads with the family
  ## the resolver put first, and stops at `heMaxAddresses`.
  var v6, v4: seq[string]
  for ip in ips:
    if ':' in ip: v6.add ip else: v4.add ip
  let (a, b) = if ips.len > 0 and ':' in ips[0]: (v6, v4) else: (v4, v6)
  var i = 0
  while i < a.len or i < b.len:
    if i < a.len: result.add a[i]
    if i < b.len: result.add b[i]
    inc i
  if result.len > heMaxAddresses: result.setLen(heMaxAddresses)

proc resolveAddrs*(host: string, port: int): seq[string] =
  ## Numeric addresses for `host` in the resolver's order (RFC 6724), interleaved
  ## by family for Happy Eyeballs. We resolve ourselves so the racer can iterate
  ## them one at a time.
  var ai = getAddrInfo(host, Port(port), AF_UNSPEC, SOCK_STREAM, IPPROTO_TCP)
  defer: freeAddrInfo(ai)   # freed even if getAddrString raises mid-walk
  var it = ai
  var raw: seq[string]
  while it != nil:
    # Into a buffer of our own. The overload that returns the string formats IPv4 with
    # `inet_ntoa`, whose static buffer all threads share on macOS and musl: another
    # thread at it (any `accept` does) garbled the address, or put its own there, and
    # the connection went to that one.
    var ip = newString(46)
    getAddrString(it.ai_addr, ip)
    raw.add ip
    it = it.ai_next
  interleaveFamilies(raw)

# --- which failure to report when every address failed ------------------
#
# A backend that loses an address after connecting to it (a refused certificate, a
# broken handshake) tries the ones left, and may then fail on those too, often with a
# plain "connection refused". Reporting whichever came last hid the one that matters:
# an intercepted or misconfigured server looked like a server that was down.

type CertRejection = object of CatchableError
  ## Never raised: it is the `parent` of an error that means the peer's certificate
  ## was refused, so the address-fallback loops can tell that from any other failed
  ## attempt without changing the exception type callers catch.

proc isCertRejection*(e: ref Exception): bool {.raises: [].} =
  ## Whether `e` reports that the peer's certificate was refused: by the chain or
  ## identity check, an SPKI pin, or the verify callback.
  not e.isNil and not e.parent.isNil and e.parent of CertRejection

proc markCertRejection*(e: ref CatchableError) {.raises: [].} =
  ## Mark `e` as a certificate rejection. A verify callback may raise an error of its
  ## own that already has a cause, or raise the same object twice, so that cause is
  ## kept below the mark and the mark is added once.
  if not e.isCertRejection:
    e.parent = newException(CertRejection, "certificate rejected", e.parent)

proc keepFailure*(kept: var ref CatchableError, e: ref CatchableError)
    {.raises: [].} =
  ## Record that an attempt on one address failed with `e`. The latest failure is the
  ## one kept, except that a certificate rejection only gives way to another one.
  if not kept.isCertRejection or e.isCertRejection: kept = e
