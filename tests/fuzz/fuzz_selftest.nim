## Not a target: planted bugs, to show that the runner reports a finding . See selftest.sh.
include ./fuzzlib

fuzzMain:
  if input.len >= 3 and input[1] == 'U' and input[2] == 'G':
    if input[0] == 'B': raise newException(IOError, "planted")   # unseen by libFuzzer alone
    if input[0] == 'D': discard input[input.len + input.len]     # a Defect
