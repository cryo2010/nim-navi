/* recv() for hostile_test.nim, which links this file: it stands in front of libc's. While
 * `navi_flood` is set a UDP socket never runs dry: somebody sends garbage to it faster
 * than anyone can read, as anybody who can fake the server's address may. */
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

int navi_flood = 0;

ssize_t recv(int fd, void *buf, size_t len, int flags) {
  int type = 0;
  socklen_t size = sizeof type;
  const ssize_t n = recvfrom(fd, buf, len, flags, 0, 0);
  if (n >= 0 || !navi_flood || len < 60 ||
      getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) != 0 || type != SOCK_DGRAM)
    return n;
  memset(buf, 0x41, 60);
  return 60;
}
