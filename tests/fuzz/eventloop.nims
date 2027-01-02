# Included by the .nims file of each target that runs a real event loop, which costs far
# more per input than a parser does. run.sh leaves out some of UBSan for them as well. A
# replay is built without all this.
when defined(libfuzzer):
  # Every future takes a stack trace with it otherwise. Nim's own checks stay on.
  switch("define", "release")
  switch("stackTrace", "off")
  switch("lineTrace", "off")
  switch("opt", "speed")
