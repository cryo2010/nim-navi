## Unix socket paths on the sync backend; see unix_path_spec.nim.
import unittest
import std/[os, strutils, tempfiles]
import navi/backend/sync as be

const backendName = "sync"
proc dial(path: string) =
  be.connect("x.test", 80, false, TlsConfig(),
             ProxyTarget(kind: pkUnix, host: path)).close()

include ./unix_path_spec
