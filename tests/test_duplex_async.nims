# support_duplex.nim's connection threads leave strings in a table that outlives them.
# Nim's own allocator keeps a thread's heap header in thread-local storage, so freeing
# such a string later writes to memory that went with the thread; malloc has no owner.
switch("define", "useMalloc")
