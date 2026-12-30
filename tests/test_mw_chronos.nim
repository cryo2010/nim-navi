## Batteries middleware on the chronos client: cache end to end and instantiation
## of every async factory (chronos enforces gcsafe/strict-raises, so this proves
## the shared async source is accepted there too). The spec body is shared with
## test_mw_async.nim via mw_batteries_spec.nim, so a test added there runs here too.

import std/[unittest, strutils, monotimes]
from std/times import inMilliseconds
from std/sequtils import nil
import navi/chronos
import navi/chronos/mw
import ./support_script
from navi/core/response as navi_errors import nil

const mwBackendName = "chronos"

include ./mw_batteries_spec
include ./mw_queue_spec
