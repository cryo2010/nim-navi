## Dates in header fields: `Expires`, `Date`, `Retry-After`, and `Expires` of a cookie.
##
## Written by hand because `times.parse` raises a Defect (`IndexDefect`, `RangeDefect`)
## on input such as a cut-off zone or a minute of 60. No handler catches one, so a
## single response header ended the program (#530). Pure, and shared by every client.

import std/[strutils, times, options]
export options

const
  delimiters = {'\x09', '\x20'..'\x2F', '\x3B'..'\x40', '\x5B'..'\x60', '\x7B'..'\x7E'}
    ## RFC 6265 5.1.1. A colon is none of them, so a time stays in one piece.
  months = ["jan", "feb", "mar", "apr", "may", "jun",
            "jul", "aug", "sep", "oct", "nov", "dec"]

proc number(s: string, at: var int, minDigits, maxDigits: int): int =
  ## The number at `at`, which moves past it, or -1 unless it has `minDigits` to
  ## `maxDigits` digits.
  let start = at
  while at < s.len and s[at] in Digits:
    if at - start == maxDigits: return -1
    result = result * 10 + ord(s[at]) - ord('0')
    inc at
  if at - start < minDigits: result = -1

proc timeOfDay(token: string): int =
  ## Seconds since midnight of an `h:m:s` token, or -1 if it is none. A leap second is
  ## let through: IMF-fixdate allows it.
  var at = 0
  let h = token.number(at, 1, 2)
  if h notin 0..23 or at >= token.len or token[at] != ':': return -1
  inc at
  let m = token.number(at, 1, 2)
  if m notin 0..59 or at >= token.len or token[at] != ':': return -1
  inc at
  let s = token.number(at, 1, 2)
  if s notin 0..60: return -1
  h * 3600 + m * 60 + s

proc monthOf(token: string): int =
  ## 1 to 12 by the first three letters, or 0.
  if token.len >= 3:
    result = months.find(token[0 .. 2].toLowerAscii) + 1

proc daysInMonth(year, month: int): int =
  case month
  of 2: (if year mod 4 == 0 and (year mod 100 != 0 or year mod 400 == 0): 29 else: 28)
  of 4, 6, 9, 11: 30
  else: 31

proc daysSinceEpoch(year, month, day: int): int64 =
  ## Days from 1970-01-01 in the Gregorian calendar, for years from 1 on. Years are
  ## counted from March, which puts the leap day last.
  let y = if month <= 2: year - 1 else: year
  let dayOfYear = (153 * ((month + 9) mod 12) + 2) div 5 + day - 1
  int64(y) * 365 + int64(y div 4 - y div 100 + y div 400 + dayOfYear) - 719_468

proc parseHttpDate*(s: string): Option[Time] {.raises: [].} =
  ## The moment `s` names, or none if it is not a date. Never raises, whatever `s` is.
  ##
  ## This is the algorithm RFC 6265 5.1.1 demands for cookies: it looks for a time, a
  ## day, a month and a year in that order of precedence and ignores the rest, the zone
  ## included, as every date is in GMT. It thus takes all three forms of RFC 9110 5.6.7
  ## (IMF-fixdate, RFC 850 and asctime) and the many variants that servers send.
  var time, day, month, year = -1
  for token in s.split(delimiters):
    if token.len == 0: continue
    if time < 0:
      time = timeOfDay(token)
      if time >= 0: continue
    var at = 0
    if day < 0:
      day = token.number(at, 1, 2)
      if day >= 0: continue
    if month < 0:
      let m = monthOf(token)
      if m > 0:
        month = m
        continue
    if year < 0:
      at = 0
      year = token.number(at, 2, 4)
  if year in 0..69: year += 2000
  elif year in 70..99: year += 1900
  if time < 0 or month < 0 or year < 1601 or day < 1 or day > daysInMonth(year, month):
    return none(Time)
  some(fromUnix(daysSinceEpoch(year, month, day) * 86_400 + time))
