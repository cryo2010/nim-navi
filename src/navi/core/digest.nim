## HTTP Digest access authentication (RFC 7616 / RFC 2617).
##
## Pure: no I/O. The engine sends a request, and if the server answers 401 with a
## `WWW-Authenticate: Digest ...` challenge, it calls `digestAuthHeader` to build
## the `Authorization: Digest ...` response and retries once.
##
## The MD5, MD5-sess, SHA-256, and SHA-256-sess algorithms are supported (the
## hash follows the challenge's `algorithm`; an absent one means MD5). The `qop`
## values `auth` and the legacy no-qop form are supported; `auth-int` (which
## hashes the request body) is not.

import std/[strutils, random, times, options]
import checksums/md5, checksums/sha2
import ./headers, ./request, ./response, ./url
export options

# Prefer OpenSSL EVP (hardware SHA) when TLS is linked and libcrypto resolves
# (linked in, or by soname on Linux; see backend/evpdigest); else the pure-Nim
# `checksums` above. Digest auth is low-volume (per-401 challenge), so this is a
# consistency/acceleration win, not a hot path.
when defined(ssl) and not defined(js):
  import ../backend/evpdigest

type
  DigestChallenge* = object
    realm*, nonce*, opaque*, algorithm*, qop*: string

proc parseChallenges(header: string): seq[DigestChallenge] {.raises: [].} =
  ## The Digest challenges of a `WWW-Authenticate` value that carry a realm and a nonce
  ## (what we need to answer). A value may hold several challenges, of any scheme.
  const ws = {' ', '\t'}
  var ch: DigestChallenge
  var digest, realm, nonce = false       # of the challenge being read
  var i = 0
  template finish() =
    if digest and realm and nonce: result.add ch
  while true:
    while i < header.len and header[i] in ws + {','}: inc i
    if i >= header.len: break
    let start = i
    while i < header.len and header[i] notin ws + {',', '='}: inc i
    let name = header[start ..< i].toLowerAscii
    while i < header.len and header[i] in ws: inc i
    if i >= header.len or header[i] != '=':      # no parameter: a new scheme
      finish()
      ch = DigestChallenge()
      digest = name == "digest"
      realm = false
      nonce = false
      continue
    inc i
    while i < header.len and header[i] in ws: inc i
    var value = ""
    if i < header.len and header[i] == '"':      # quoted string (may contain commas)
      inc i
      while i < header.len and header[i] != '"':
        if header[i] == '\\' and i + 1 < header.len: inc i     # quoted-pair
        value.add header[i]
        inc i
      inc i                                      # past closing quote
    else:
      let start = i
      while i < header.len and header[i] != ',': inc i
      value = header[start ..< i].strip()
    case name
    of "realm": ch.realm = value; realm = true
    of "nonce": ch.nonce = value; nonce = true
    of "opaque": ch.opaque = value
    of "algorithm": ch.algorithm = value
    of "qop": ch.qop = value
    else: discard
  finish()

proc parseChallenge*(header: string): Option[DigestChallenge]
  {.raises: [].} =
  ## The first Digest challenge of a `WWW-Authenticate` value; none if there is none that
  ## carries a realm and a nonce.
  let all = parseChallenges(header)
  if all.len > 0: some(all[0]) else: none(DigestChallenge)

proc algorithmBase(algorithm: string): string =
  ## The hash family of a Digest `algorithm`, lowercased and without the `-sess`
  ## session suffix. "" (the default) means MD5.
  let a = algorithm.toLowerAscii
  if a.endsWith("-sess"): a[0 ..< a.len - "-sess".len] else: a

proc algorithmRank(ch: DigestChallenge): int =
  ## Preference among the algorithms we implement: SHA-256 over MD5. 0 means the
  ## challenge uses an algorithm we cannot answer.
  case algorithmBase(ch.algorithm)
  of "sha-256": 2
  of "", "md5": 1
  else: 0

proc bestChallenge*(wwwAuthenticate: openArray[string]): Option[DigestChallenge] =
  ## From all `WWW-Authenticate` header values, pick the strongest Digest
  ## challenge we can answer -- SHA-256 in preference to MD5 -- so a server that
  ## offers both is answered with the stronger hash. Returns none when none is a
  ## Digest challenge with an implemented algorithm.
  var best: DigestChallenge
  var bestRank = 0
  for value in wwwAuthenticate:
    for ch in parseChallenges(value):
      if algorithmRank(ch) > bestRank:
        bestRank = algorithmRank(ch)
        best = ch
  if bestRank > 0: some(best) else: none(DigestChallenge)

proc md5hex(s: string): string =
  when defined(ssl) and not defined(js):
    if evpAvailable(): return evpMd5Hex(s)
  $toMD5(s)

proc sha256hex*(s: string): string =
  when defined(ssl) and not defined(js):
    if evpAvailable(): return evpSha256Hex(s)
  var h = initSha_256()
  h.update(s)
  $h.digest()

proc pickQop(offered: string): string =
  ## Choose `auth` when the server offers it (possibly among a list); return ""
  ## for the legacy no-qop challenge. `auth-int` alone is unsupported.
  for candidate in offered.split(','):
    if candidate.strip().toLowerAscii == "auth":
      return "auth"
  ""

proc quoteEscape(s: string): string =
  ## Escape a value for a Digest quoted-string parameter (RFC 7616 quoted-pair):
  ## backslash-escape `\` and `"`, and drop CR/LF/NUL so a crafted username cannot
  ## inject header content or terminate the quoted string. The digest hash (ha1) is
  ## computed over the raw values; only what the header echoes is escaped.
  result = newStringOfCap(s.len)
  for c in s:
    case c
    of '\r', '\n', '\0': discard
    of '\\', '"': result.add('\\'); result.add(c)
    else: result.add(c)

proc newCnonce(): string =
  var rng = initRand(getTime().toUnix xor getTime().nanosecond)
  for _ in 0 ..< 16:
    result.add("0123456789abcdef"[rng.rand(15)])

proc digestAuthHeader*(user, pass, httpMethod, uri: string,
                       ch: DigestChallenge, cnonce = ""): string =
  ## Build the `Authorization: Digest ...` value answering `ch`. `uri` is the
  ## request-target (path plus query); `httpMethod` is the verb. `cnonce` is
  ## generated when empty; pass one only to make the output deterministic (tests).
  ##
  ## Returns "" when the challenge's `algorithm` is not one we implement (only
  ## MD5/MD5-sess and SHA-256/SHA-256-sess, or absent = MD5). Answering an
  ## unsupported algorithm with an MD5 digest while echoing that algorithm would
  ## be a self-contradictory header the server rejects, so the caller should skip
  ## the retry instead.
  let sessAlg = ch.algorithm.toLowerAscii.endsWith("-sess")
  let base = algorithmBase(ch.algorithm)
  if base notin ["", "md5", "sha-256"]:
    return ""
  let useSha256 = base == "sha-256"
  template h(s: string): string =
    (if useSha256: sha256hex(s) else: md5hex(s))

  var ha1 = h(user & ":" & ch.realm & ":" & pass)
  let qop = pickQop(ch.qop)
  let cnonce = if cnonce.len > 0: cnonce else: newCnonce()
  const nc = "00000001"
  if sessAlg:
    ha1 = h(ha1 & ":" & ch.nonce & ":" & cnonce)
  let ha2 = h(httpMethod & ":" & uri)
  let response =
    if qop.len > 0:
      h(ha1 & ":" & ch.nonce & ":" & nc & ":" & cnonce & ":" & qop & ":" & ha2)
    else:
      h(ha1 & ":" & ch.nonce & ":" & ha2)

  result = "Digest "
  var first = true
  # A `name="value"` (quoted) or `name=value` (bare token) Digest parameter,
  # comma-separated. Grouping the repeated `", name=\"...\""` splices into one
  # place keeps the quoting and separators consistent across the params below.
  template param(name, value: string, quoted: bool) =
    if not first: result.add ", "
    first = false
    result.add name
    result.add '='
    if quoted:
      result.add '"'; result.add value; result.add '"'
    else:
      result.add value

  param("username", quoteEscape(user), true)
  param("realm", quoteEscape(ch.realm), true)
  param("nonce", quoteEscape(ch.nonce), true)
  param("uri", quoteEscape(uri), true)
  param("response", response, true)
  if qop.len > 0:
    param("qop", qop, false)
    param("nc", nc, false)
  if qop.len > 0 or sessAlg:             # a session key is made with it
    param("cnonce", cnonce, true)
  if ch.opaque.len > 0:
    param("opaque", quoteEscape(ch.opaque), true)
  if ch.algorithm.len > 0:
    param("algorithm", ch.algorithm, false)

proc digestAnswer*(auth: Auth, req: Request, resp: Response): string =
  ## The `Authorization` that answers the digest challenge of `resp`, a response to `req`,
  ## or "" if there is none to answer: another status or kind of credentials, an
  ## `Authorization` of the caller's, or no challenge that navi can meet. Whether the
  ## origin is one to answer, and whether the body can be sent again, is the caller's to
  ## decide.
  if resp.status != 401 or auth.kind != akDigest or req.headers.contains("authorization"):
    return ""
  let challenge = bestChallenge(resp.headers.getAll("www-authenticate"))
  if challenge.isNone: return ""
  digestAuthHeader(auth.user, auth.pass, $req.verb, req.url.requestTarget, challenge.get)
