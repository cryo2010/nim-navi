## Unix socket paths on chronos; see unix_path_spec.nim.
import unittest
import pkg/chronos
import std/[os, strutils, tempfiles]
import navi/backend/chronos as be

const backendName = "chronos"
proc dial(path: string) =
  waitFor be.close(waitFor be.connect("x.test", 80, false, TlsConfig(),
                                      ProxyTarget(kind: pkUnix, host: path)))

include ./unix_path_spec
