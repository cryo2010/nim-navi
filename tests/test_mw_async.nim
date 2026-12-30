## Batteries middleware on the asyncdispatch client: cache end to end and
## instantiation of every async factory (proving the shared async source compiles
## and runs on this backend). The spec body is shared with test_mw_chronos.nim via
## mw_batteries_spec.nim, so a test added there runs under both backends.

import std/[unittest, strutils, monotimes]
from std/times import inMilliseconds
from std/sequtils import nil
import navi/asyncdispatch
import navi/asyncdispatch/mw
import ./support_script
from navi/core/response as navi_errors import nil

const mwBackendName = "asyncdispatch"

include ./mw_batteries_spec
include ./mw_queue_spec
