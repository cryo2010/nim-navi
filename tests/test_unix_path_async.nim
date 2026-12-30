## Unix socket paths on asyncdispatch; see unix_path_spec.nim.
import unittest
import std/[asyncdispatch, os, strutils, tempfiles]
import navi/backend/asyncdispatch as be

const backendName = "asyncdispatch"
proc dial(path: string) =
  waitFor be.close(waitFor be.connect("x.test", 80, false, TlsConfig(),
                                      ProxyTarget(kind: pkUnix, host: path)))

include ./unix_path_spec
