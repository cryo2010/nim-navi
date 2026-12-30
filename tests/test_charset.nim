## Response.text charset decoding.
import unittest
import navi/core/[headers, response]

proc resp(body, contentType: string): Response =
  var h = initHeaders()
  if contentType.len > 0: h.add("content-type", contentType)
  initResponse(200, "OK", "HTTP/1.1", h, body)

suite "Response.text charset decoding":
  test "a UTF-8 body should pass through unchanged":
    check resp("caf\xC3\xA9", "text/plain; charset=utf-8").text == "caf\xC3\xA9"

  test "a body with no charset should default to UTF-8":
    check resp("hello", "text/plain").text == "hello"

  test "an ISO-8859-1 body should be decoded to UTF-8":
    # 0xE9 is 'é' in Latin-1 -> U+00E9 -> UTF-8 0xC3 0xA9
    check resp("caf\xE9", "text/plain; charset=iso-8859-1").text == "caf\xC3\xA9"

  test "a Windows-1252 body should decode the 0x80-0x9F range":
    # 0x80 is the euro sign in cp1252 -> U+20AC -> UTF-8 0xE2 0x82 0xAC
    check resp("\x80", "text/html; charset=windows-1252").text == "\xE2\x82\xAC"

  test "a quoted charset label should be honored":
    check resp("caf\xE9", "text/plain; charset=\"latin-1\"").text == "caf\xC3\xA9"

  test "a UTF-8 BOM should be stripped":
    check resp("\xEF\xBB\xBFhi", "text/plain").text == "hi"

  test "a UTF-16LE body with BOM should be decoded":
    check resp("\xFF\xFEh\x00i\x00", "text/plain").text == "hi"

  test "a UTF-16BE body with BOM should be decoded":
    check resp("\xFE\xFF\x00h\x00i", "text/plain").text == "hi"

  test "a UTF-16 label without BOM should be decoded as little-endian":
    check resp("h\x00i\x00", "text/plain; charset=utf-16").text == "hi"

  test "a UTF-16 surrogate pair should decode to an astral code point":
    # U+1F600 (grinning face) as UTF-16LE: D83D DE00
    check resp("\x3D\xD8\x00\xDE", "text/plain; charset=utf-16le").text == "\xF0\x9F\x98\x80"

  test "an unknown charset should fall back to the raw bytes":
    check resp("caf\xE9", "text/plain; charset=shift_jis").text == "caf\xE9"

  test "a BOM should win over a conflicting charset label":
    check resp("\xFF\xFEh\x00i\x00", "text/plain; charset=iso-8859-1").text == "hi"

suite "Response.text and what cannot be decoded (#563)":
  const bad = "\xEF\xBF\xBD"

  test "a UTF-16 surrogate without its other half should become U+FFFD":
    check resp("\x00\xD8", "text/plain; charset=utf-16le").text == bad
    check resp("\xD8\x3D\xDE", "text/plain; charset=utf-16be").text == bad
    check resp("\x00\xDCa\x00", "text/plain; charset=utf-16le").text == bad & "a"
    check resp("\x3D\xD8\x3D\xD8\x00\xDE", "text/plain; charset=utf-16le").text ==
      bad & "\xF0\x9F\x98\x80"

  test "half a UTF-16 unit at the end should become U+FFFD":
    check resp("\xFF\xFEa\x00b", "text/plain").text == "a" & bad

  test "a byte over 0x7F should become U+FFFD in US-ASCII":
    check resp("a\x80\xFFb", "text/plain; charset=us-ascii").text == "a" & bad & bad & "b"

  test "malformed UTF-8 should become U+FFFD, once for each broken character":
    # The expected values are what Python's errors="replace" and the browsers give.
    for (body, want) in {
        "a\xFF\xC3": "a" & bad & bad,
        "\xC0\xAF": bad & bad,                            # too long a form of "/"
        "\xED\xA0\x80": bad & bad & bad,                  # an encoded surrogate
        "\xE2\x82x": bad & "x",                           # cut short
        "\xF0\x9F\x98": bad,                              # cut short by the end
        "\xF4\x90\x80\x80": bad & bad & bad & bad,        # past U+10FFFF
        "\xE0\x80\x80": bad & bad & bad,
        "\xF0\x9F\x98\x80\xFFend": "\xF0\x9F\x98\x80" & bad & "end",
        "0123456789\x80abcdefghijk\xC3\xA9": "0123456789" & bad & "abcdefghijk\xC3\xA9"}:
      check resp(body, "text/plain; charset=utf-8").text == want
      check resp(body, "").text == want
      check resp("\xEF\xBB\xBF" & body, "text/plain").text == want

  test "a valid character of every length should pass through":
    let all = "a\xC2\x80\xDF\xBF\xE0\xA0\x80\xED\x9F\xBF\xEE\x80\x80\xEF\xBF\xBF" &
              "\xF0\x90\x80\x80\xF4\x8F\xBF\xBF"
    check resp(all, "text/plain").text == all

  test "a charset inside the quoted value of another parameter should not count":
    check resp("h\x00i\x00", "text/plain; x=\"a;charset=latin1\"; charset=utf-16le").text == "hi"
    check resp("h\x00i\x00", "text/plain; x=\"a\\\";charset=latin1\"; CharSet = \"UTF-16LE\"").text == "hi"
    check resp("caf\xE9", "text/plain; xcharset=utf-16le; charset='latin1' ; charset=utf-8").text ==
      "caf\xC3\xA9"
