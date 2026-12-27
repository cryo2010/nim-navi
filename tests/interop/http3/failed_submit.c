/* nghttp3_conn_submit_request() for hostile_test.nim, which links this file: it stands in
 * front of the library's, so that a check can make a request fail between the opening of
 * its stream and its first byte. Otherwise only a lack of memory does that. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <nghttp3/nghttp3.h>

int navi_failing_submits = 0; /* how many of the next ones fail */

int nghttp3_conn_submit_request(nghttp3_conn *conn, int64_t sid, const nghttp3_nv *nva,
                                size_t nvlen, const nghttp3_data_reader *dr, void *user) {
  int (*real)(nghttp3_conn *, int64_t, const nghttp3_nv *, size_t,
              const nghttp3_data_reader *, void *);
  if (navi_failing_submits > 0) {
    --navi_failing_submits;
    return NGHTTP3_ERR_NOMEM;
  }
  *(void **)&real = dlsym(RTLD_NEXT, "nghttp3_conn_submit_request");
  return real(conn, sid, nva, nvlen, dr, user);
}
