/* A getaddrinfo for tests: a name that starts with "silent" gets no answer until
 * navi_test_dns_answer, and is 127.0.0.1 then; so is one that starts with "lost", but only
 * the first who asks has to wait; "missing.test" does not exist. The rest is the system's. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <string.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int answering = 0, asked = 0, lost = 0;

typedef int (*lookup)(const char *, const char *, const struct addrinfo *,
                      struct addrinfo **);

int getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                struct addrinfo **found) {
  int loses = host && strncmp(host, "lost", 4) == 0;
  if (loses || (host && strncmp(host, "silent", 6) == 0)) {
    pthread_mutex_lock(&lock);
    asked++;
    while (!answering && !(loses && lost++ > 0)) pthread_cond_wait(&changed, &lock);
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
  pthread_cond_broadcast(&changed);
  pthread_mutex_unlock(&lock);
}

int navi_test_dns_asked(void) {
  pthread_mutex_lock(&lock);
  int n = asked;
  pthread_mutex_unlock(&lock);
  return n;
}
