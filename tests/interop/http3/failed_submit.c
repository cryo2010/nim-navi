/* nghttp3_conn_submit_request() and nghttp3_conn_writev_stream() for hostile_test.nim, which
 * links this file: they stand in front of the library's, so that a check can make a request
 * fail between the opening of its stream and its first byte, or a connection in the middle
 * of a packet. Otherwise only a lack of memory does that. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <nghttp3/nghttp3.h>

int navi_failing_submits = 0; /* how many of the next ones fail */
int navi_failing_writes = 0;  /* which call after the next request fails, 0 = none */
int navi_writes_afterwards = 0; /* the calls since then */
static int submitted = 0;     /* that request was made */

int nghttp3_conn_submit_request(nghttp3_conn *conn, int64_t sid, const nghttp3_nv *nva,
                                size_t nvlen, const nghttp3_data_reader *dr, void *user) {
  int (*real)(nghttp3_conn *, int64_t, const nghttp3_nv *, size_t,
              const nghttp3_data_reader *, void *);
  if (navi_failing_submits > 0) {
    --navi_failing_submits;
    return NGHTTP3_ERR_NOMEM;
  }
  submitted = navi_failing_writes > 0;
  *(void **)&real = dlsym(RTLD_NEXT, "nghttp3_conn_submit_request");
  return real(conn, sid, nva, nvlen, dr, user);
}

nghttp3_ssize nghttp3_conn_writev_stream(nghttp3_conn *conn, int64_t *sid, int *fin,
                                         nghttp3_vec *vec, size_t veccnt) {
  nghttp3_ssize (*real)(nghttp3_conn *, int64_t *, int *, nghttp3_vec *, size_t);
  if (submitted && navi_failing_writes > 0 && --navi_failing_writes == 0) {
    submitted = 0;
    navi_writes_afterwards = 0;
    return NGHTTP3_ERR_NOMEM;
  }
  ++navi_writes_afterwards;
  *(void **)&real = dlsym(RTLD_NEXT, "nghttp3_conn_writev_stream");
  return real(conn, sid, fin, vec, veccnt);
}
