## Telling a peer that has stopped reading from one that is slow (backend/unsent).
import unittest
import std/[monotimes, nativesockets, net, os, times]
import navi/backend/unsent
import ./support_port

proc pair(): tuple[client, server: Socket] =
  let listener = listenAnywhere(rcvBuf = 8192)
  result.client = newSocket(buffered = false)
  result.client.connect("127.0.0.1", Port(awaitPort()))
  listener.accept(result.server)
  listener.close()

suite "progress of a send":
  test "one write call should never get more than a C int can hold":
    when sizeof(int) == 8:
      check sendLen(3 shl 30).cint > 0
      check sendLen(high(int)).cint > 0
    check sendLen(high(int32)).cint > 0
    check sendLen(5) == 5

  test "a peer that takes as much as is handed over has made progress":
    # What is left stays level then, which was taken for a stall.
    let fd = osInvalidSocket           # the system says nothing: only `accepted` counts
    let waits = new(SendWaits)
    var seen = look(waits, fd)
    check not seen.progressed(waits, fd)
    waits.accepted += 1000
    check seen.progressed(waits, fd)
    check not seen.progressed(waits, fd)

  test "a small send should not make a reader wait longer":
    let (client, server) = pair()
    let fd = client.getFd
    let waits = new(SendWaits)
    var limit = startRead(waits, fd, 200)
    let start = getMonoTime()
    var ms = 0
    while not limit.expired(waits, fd) and ms < 2000:
      client.send("ping")
      waits.accepted += 4
      check server.recv(4) == "ping"
      sleep(10)
      ms = int((getMonoTime() - start).inMilliseconds)
    check ms in 150 .. 1500
    client.close()
    server.close()

  test "a write that found no room should renew a reader's limit, and only then":
    let fd = osInvalidSocket
    let waits = new(SendWaits)
    var limit = startRead(waits, fd, 100)
    let wait = beginWait(waits)
    sleep(150)
    check not limit.expired(waits, fd)       # the write has its own limit
    endWait(waits, wait)
    check not limit.expired(waits, fd)
    sleep(150)
    check limit.expired(waits, fd)

  when defined(windows):
    test "a ping that is slow to complete should not renew a reader's limit":
      # An overlapped write waits for its completion even if there was room, on a busy
      # machine for longer than any threshold.
      let fd = osInvalidSocket
      let waits = new(SendWaits)
      var limit = startRead(waits, fd, 200)
      for _ in 1 .. 3:
        let wait = beginWait(waits, 20)
        sleep(80)
        discard limit.expired(waits, fd)       # also in the middle of one
        endWait(waits, wait)
      check limit.expired(waits, fd)
      # Small pieces of an upload do count, once they add up.
      limit = startRead(waits, fd, 200)
      for _ in 1 .. 5:
        let wait = beginWait(waits, 4096)
        sleep(80)
        endWait(waits, wait)
      check not limit.expired(waits, fd)

  when defined(linux) or defined(macosx):
    test "a peer that works through a backlog owes no answer yet":
      let (client, server) = pair()
      let fd = client.getFd
      fd.setBlocking(false)
      let waits = new(SendWaits)
      var chunk = newString(1 shl 16)
      proc fill() =                          # until the kernel is full
        while true:
          let n = send(fd, addr chunk[0], cint chunk.len, 0'i32)
          if n <= 0: break
          waits.accepted += n
      fill()
      var limit = startRead(waits, fd, 200)
      check limit.waitMs <= 51               # looks often while there is a backlog
      let start = getMonoTime()              # nothing is read: that is a stall
      var ms = 0
      while not limit.expired(waits, fd) and ms < 3000:
        sleep(limit.waitMs)                  # the last segments may still arrive
        ms = int((getMonoTime() - start).inMilliseconds)
      check ms in 150 .. 1500
      limit = startRead(waits, fd, 200)
      for _ in 1 .. 8:
        var got = 0
        while got < 1 shl 18:
          got += server.recv(1 shl 14).len
          fill()
        sleep(50)
        check not limit.expired(waits, fd)
      client.close()
      server.close()
