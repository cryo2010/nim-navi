/* send() and recv() for verify_test.nim, which links this file: they stand in front of
 * libc's, so that a check can make the UDP socket fail the way a firewall, a small path
 * MTU or an ICMP error does, none of which an unprivileged container can produce.
 * Everything but the injected fault goes through unchanged. */
#include <errno.h>
#include <sys/socket.h>
#include <sys/types.h>

int navi_fault_errno = 0;      /* what a failing call reports */
int navi_fault_sends = 0;      /* how many of the next datagrams sent fail */
int navi_fault_after_recv = 0; /* fail the recv after the next datagram received */

static int is_udp(int fd) {
  int type = 0;
  socklen_t len = sizeof type;
  return getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0 && type == SOCK_DGRAM;
}

ssize_t send(int fd, const void *buf, size_t len, int flags) {
  if (navi_fault_sends > 0 && is_udp(fd)) {
    --navi_fault_sends;
    errno = navi_fault_errno;
    return -1;
  }
  return sendto(fd, buf, len, flags, 0, 0);
}

ssize_t recv(int fd, void *buf, size_t len, int flags) {
  static int received = 0;
  ssize_t n;
  if (navi_fault_after_recv && received && is_udp(fd)) {
    navi_fault_after_recv = received = 0;
    errno = navi_fault_errno;
    return -1;
  }
  n = recvfrom(fd, buf, len, flags, 0, 0);
  if (navi_fault_after_recv && n > 0 && is_udp(fd)) received = 1;
  return n;
}
