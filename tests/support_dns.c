/* A getaddrinfo for tests: a name that starts with "silent" gets no answer until
 * navi_test_dns_answer, and is 127.0.0.1 then; so is one that starts with "lost", but only
 * the first who asks after a navi_test_dns_answer(0) has to wait; "missing.test" does not
 * exist. The rest is the system's. Nobody waits longer than 20 s in all, so that a test
 * fails, rather than hangs, when navi does. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <netdb.h>
#include <pthread.h>
#include <string.h>
#include <time.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int answering = 0, asked = 0, lost = 0, late = 0, blocked = 0;

typedef int (*lookup)(const char *, const char *, const struct addrinfo *,
                      struct addrinfo **);

int getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                struct addrinfo **found) {
  int loses = host && strncmp(host, "lost", 4) == 0;
  if (loses || (host && strncmp(host, "silent", 6) == 0)) {
    pthread_mutex_lock(&lock);
    asked++;
    sigset_t mask;
    pthread_sigmask(SIG_SETMASK, NULL, &mask);
    blocked = sigismember(&mask, SIGTERM) && sigismember(&mask, SIGINT);
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 20;
    int waits = !loses || lost++ == 0;
    while (waits && !answering && !late)
      if (pthread_cond_timedwait(&changed, &lock, &until) == ETIMEDOUT) late = 1;
    pthread_mutex_unlock(&lock);
    host = "127.0.0.1";
  } else if (host && strcmp(host, "missing.test") == 0) {
    errno = EINPROGRESS;
    return EAI_NONAME;
  }
  return ((lookup)dlsym(RTLD_NEXT, "getaddrinfo"))(host, service, hints, found);
}

void navi_test_dns_answer(int on) {
  pthread_mutex_lock(&lock);
  answering = on;
  if (!on) lost = late = 0;
  pthread_cond_broadcast(&changed);
  pthread_mutex_unlock(&lock);
}

/* Whether the thread that asked last leaves the program's signals to others. */
int navi_test_dns_blocks_signals(void) {
  pthread_mutex_lock(&lock);
  int on = blocked;
  pthread_mutex_unlock(&lock);
  return on;
}

int navi_test_dns_asked(void) {
  pthread_mutex_lock(&lock);
  int n = asked;
  pthread_mutex_unlock(&lock);
  return n;
}
