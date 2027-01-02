// Fuzz target: HTTP/3 against a hostile server, which is the C++ half of navi's client
// (src/navi/backend/h3client.cpp) on top of the real nghttp3.
//
// A fuzzer cannot get through QUIC's encryption, so this takes the place of ngtcp2: the
// functions that the client calls on it are the ones below, and they call the client's
// callbacks as ngtcp2 does (lib/ngtcp2_conn.c). The input is a script of what the server
// sends on its streams, well-formed or not, and of what the client does in between. Whatever
// the server sends:
//
// - the result does not depend on how the bytes of a stream are cut into packets
// - a response that is complete and correct comes out exactly as it was sent
// - flow-control credit is conserved: a leak would stall a long-lived connection, and too
//   much of it would let the server fill the memory
// - a body, and a section of fields, stay within their caps
// - the error of one response is not one of the connection, and as long as that has not
//   failed, a new request on it works
// - what is sent stays readable until it is acknowledged, a request is never ended with a
//   part of it missing, and one that was given up is reset
// - once every stream has ended, none is left in the client's table; nor is any memory
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "fuzzlib.h"

#include <sys/socket.h>

#include <ctime>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

// ngtcp2, the socket and the clock, as far as the client uses them once it is connected.
// (The headers are in already, and do not see these names.)
#define CONN(name) fake_##name
int CONN(shutdown_stream)(ngtcp2_conn *, std::uint32_t, std::int64_t, std::uint64_t);
int CONN(open_bidi_stream)(ngtcp2_conn *, std::int64_t *, void *);
int CONN(open_uni_stream)(ngtcp2_conn *, std::int64_t *, void *);
int CONN(extend_max_stream_offset)(ngtcp2_conn *, std::int64_t, std::uint64_t);
void CONN(extend_max_offset)(ngtcp2_conn *, std::uint64_t);
std::uint64_t CONN(get_streams_bidi_left)(ngtcp2_conn *);
int CONN(read_pkt)(ngtcp2_conn *);
ngtcp2_ssize CONN(writev_stream)(ngtcp2_conn *, std::size_t, ngtcp2_ssize *, std::uint32_t,
                                 std::int64_t, const ngtcp2_vec *, std::size_t);
ssize_t fake_recv();
int fake_clock(timespec *);
#undef ngtcp2_conn_read_pkt
#undef ngtcp2_conn_writev_stream
#define ngtcp2_conn_shutdown_stream CONN(shutdown_stream)
#define ngtcp2_conn_open_bidi_stream CONN(open_bidi_stream)
#define ngtcp2_conn_open_uni_stream CONN(open_uni_stream)
#define ngtcp2_conn_extend_max_stream_offset CONN(extend_max_stream_offset)
#define ngtcp2_conn_extend_max_offset CONN(extend_max_offset)
#define ngtcp2_conn_get_streams_bidi_left CONN(get_streams_bidi_left)
#define ngtcp2_conn_read_pkt(conn, path, pi, pkt, len, ts) CONN(read_pkt)(conn)
#define ngtcp2_conn_writev_stream(conn, path, pi, dest, room, taken, flags, sid, vec, n, ts) \
  CONN(writev_stream)(conn, room, taken, flags, sid, vec, n)
#define ngtcp2_conn_get_remote_transport_params(conn) \
  static_cast<const ngtcp2_transport_params *>(nullptr)
#define ngtcp2_conn_get_pto(conn) std::uint64_t{0}
#define ngtcp2_conn_get_expiry(conn) UINT64_MAX
#define ngtcp2_conn_handle_expiry(conn, ts) 0
#define ngtcp2_conn_del(conn) static_cast<void>(0)
#define recv(fd, buf, size, flags) fake_recv()
#define send(fd, buf, size, flags) static_cast<ssize_t>(size)
#define clock_gettime(id, t) fake_clock(t)

#include "h3client.cpp"

namespace {

using Bytes = std::vector<std::uint8_t>;    // exact in size, so that ASan sees an overrun

// navi never passes an empty one.
Bytes buffer(std::size_t size) { return Bytes(std::max<std::size_t>(size, 1)); }

constexpr std::size_t kBodyCap = 3000, kEncodedCap = 6000;
constexpr std::size_t kFieldCap = 128 * 1024;
// What navi_h3_new grants to the server.
constexpr std::uint64_t kRequestWindow = 8 * 1024 * 1024, kUniWindow = 1024 * 1024;

// ngtcp2's side of a stream.
struct Quic {
  bool uni = false;
  std::uint64_t received = 0, credited = 0;   // what navi got, and has made room for again
  bool read_shut = false, reset_received = false, stop_sent = false, stop_received = false;
  bool write_shut = false, reset = false, reset_sent = false, reset_acked = false;
  bool fin_sent = false, fin_acked = false, closed = false;
  std::optional<std::uint64_t> code;          // the first one counts
  std::string sent;
  std::size_t acked = 0;
  std::uint64_t window = 0;                   // how much more the server takes
  struct Piece { const std::uint8_t *data; std::size_t at, len; };
  std::deque<Piece> flight;                   // what ngtcp2 reads again if a packet is lost
};

struct Event {
  enum Kind { data, reset, stop, ack, window } kind;
  std::int64_t sid;
  Bytes bytes;
  bool fin = false;
  std::uint64_t n = 0;
};

// The connection that the calls above act on.
struct Network {
  H3Conn *c = nullptr;
  std::map<std::int64_t, Quic> streams;
  std::uint64_t received = 0, credited = 0;
  std::int64_t next_bidi = 0, next_uni = 2;
  std::uint64_t streams_left = 0;
  std::uint64_t first_window = 0;
  std::deque<Event> events;
  std::size_t packet = 0;                     // bytes in the packet that is being written
  std::uint64_t clock = NGTCP2_SECONDS;

  Quic *find(std::int64_t sid) {
    const auto it = streams.find(sid);
    return it == streams.end() || it->second.closed ? nullptr : &it->second;
  }
  ngtcp2_conn *handle() { return reinterpret_cast<ngtcp2_conn *>(this); }

  void still_readable(const Quic &q) const {
    if (q.reset) return;                      // nothing of it is sent again
    for (const auto &p : q.flight)
      FUZZ_CHECK(std::memcmp(p.data, q.sent.data() + p.at, p.len) == 0,
                 "a part that is not acknowledged has changed");
  }

  int close_if_over(std::int64_t sid, Quic &q) {
    if (!q.read_shut || !(q.reset ? q.reset_acked : q.fin_acked)) return 0;
    const int rv = on_stream_close(handle(), 0, sid, q.code.value_or(0), c, nullptr);
    q.closed = true;
    q.flight.clear();
    return rv;
  }

  int take(Event &e) {
    Quic *q = find(e.sid);
    if (!q) return 0;
    switch (e.kind) {
      case Event::data: {
        if (q->read_shut) return 0;
        received += e.bytes.size();
        q->received += e.bytes.size();
        if (e.fin) q->read_shut = true;
        if (q->stop_sent) credited += e.bytes.size();
        else if (const int rv = on_recv_stream_data(
                   handle(), e.fin ? NGTCP2_STREAM_DATA_FLAG_FIN : 0, e.sid, 0,
                   e.bytes.data(), e.bytes.size(), c, nullptr); rv != 0)
          return rv;
        break;
      }
      case Event::reset:
        if (q->reset_received) return 0;
        if (const int rv = on_stream_reset(handle(), e.sid, q->received, e.n, c, nullptr); rv != 0)
          return rv;
        q->read_shut = q->reset_received = true;
        if (!q->code) q->code = e.n;
        break;
      case Event::stop:
        if (q->stop_received) return 0;
        if (!q->code) q->code = e.n;
        if (const int rv = on_recv_stop_sending(handle(), e.sid, e.n, c, nullptr); rv != 0)
          return rv;
        if (!q->fin_acked) q->reset = true;
        q->write_shut = q->stop_received = true;
        return 0;
      case Event::window:
        q->window += e.n;
        return q->write_shut ? 0
               : on_extend_max_stream_data(handle(), e.sid, 0, c, nullptr);
      case Event::ack: {
        still_readable(*q);
        const std::size_t n = std::min<std::uint64_t>(e.n, q->sent.size() - q->acked);
        const bool fin = q->fin_sent && !q->fin_acked && q->acked + n == q->sent.size();
        q->acked += n;
        while (!q->flight.empty() && q->flight.front().at + q->flight.front().len <= q->acked)
          q->flight.pop_front();
        if (!q->flight.empty() && q->flight.front().at < q->acked) {
          auto &p = q->flight.front();
          const std::size_t k = q->acked - p.at;
          p = {p.data + k, p.at + k, p.len - k};
        }
        if (fin) q->fin_acked = true;
        if (n > 0 || fin)
          if (const int rv = on_acked(handle(), e.sid, q->acked - n, n, c, nullptr); rv != 0)
            return rv;
        if (q->reset_sent) q->reset_acked = true;
        break;
      }
    }
    return close_if_over(e.sid, *q);
  }
};

Network *net = nullptr;

}  // namespace

int fake_clock(timespec *t) {
  *t = {static_cast<time_t>(net->clock / NGTCP2_SECONDS),
        static_cast<long>(net->clock % NGTCP2_SECONDS)};
  return 0;
}

// An event is a datagram: this says that there is one, and fake_read_pkt takes it.
ssize_t fake_recv() {
  if (!net->events.empty()) return 1;
  errno = EAGAIN;
  return -1;
}

int fake_read_pkt(ngtcp2_conn *) {
  Event e = std::move(net->events.front());
  net->events.pop_front();
  g_authentic = true;
  return net->take(e) == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

int fake_shutdown_stream(ngtcp2_conn *, std::uint32_t, std::int64_t sid, std::uint64_t code) {
  Quic *q = net->find(sid);
  if (!q) return 0;
  if (!q->code) q->code = code;
  if (!q->read_shut) q->stop_sent = true;
  if (!q->reset && !q->fin_acked) q->write_shut = q->reset = true;
  return 0;
}

int fake_open_bidi_stream(ngtcp2_conn *, std::int64_t *sid, void *) {
  if (net->streams_left == 0) return NGTCP2_ERR_STREAM_ID_BLOCKED;
  --net->streams_left;
  *sid = net->next_bidi;
  net->next_bidi += 4;
  net->streams[*sid].window = net->first_window;
  return 0;
}

int fake_open_uni_stream(ngtcp2_conn *, std::int64_t *sid, void *) {
  *sid = net->next_uni;
  net->next_uni += 4;
  Quic &q = net->streams[*sid];
  q.uni = q.read_shut = true;
  q.window = kUniWindow;
  return 0;
}

std::uint64_t fake_get_streams_bidi_left(ngtcp2_conn *) { return net->streams_left; }

int fake_extend_max_stream_offset(ngtcp2_conn *, std::int64_t sid, std::uint64_t n) {
  if (Quic *q = net->find(sid)) {
    q->credited += n;
    FUZZ_CHECK(q->credited <= q->received, "too much credit for a stream");
  }
  return 0;
}

void fake_extend_max_offset(ngtcp2_conn *, std::uint64_t n) {
  net->credited += n;
  FUZZ_CHECK(net->credited <= net->received, "too much credit for the connection");
}

ngtcp2_ssize fake_writev_stream(ngtcp2_conn *, std::size_t size, ngtcp2_ssize *taken,
                                std::uint32_t flags, std::int64_t sid, const ngtcp2_vec *vec,
                                std::size_t n) {
  constexpr std::size_t room = 1200;
  FUZZ_CHECK(size >= room, "no room for a packet");
  *taken = -1;
  const auto finish = [] {
    for (auto &[id, q] : net->streams) {
      if (q.reset && !q.reset_sent) { q.reset_sent = true; net->packet += 20; }
    }
    return static_cast<ngtcp2_ssize>(std::exchange(net->packet, 0));
  };
  if (sid < 0) return finish();
  Quic *q = net->find(sid);
  if (!q) return NGTCP2_ERR_STREAM_NOT_FOUND;
  if (q->write_shut) return NGTCP2_ERR_STREAM_SHUT_WR;
  std::size_t offered = 0;
  for (std::size_t i = 0; i < n; ++i) offered += vec[i].len;
  if (offered > 0 && q->window == 0) return NGTCP2_ERR_STREAM_DATA_BLOCKED;
  if (net->packet >= room) return finish();
  std::size_t left = std::min<std::uint64_t>({offered, q->window, room - net->packet});
  *taken = static_cast<ngtcp2_ssize>(left);
  const bool all = left == offered;
  q->window -= left;
  net->packet += left + 20;
  for (std::size_t i = 0; i < n && left > 0; ++i) {
    const std::size_t k = std::min(left, vec[i].len);
    if (k == 0) continue;
    q->flight.push_back({vec[i].base, q->sent.size(), k});
    q->sent.append(reinterpret_cast<const char *>(vec[i].base), k);
    left -= k;
  }
  if (all && (flags & NGTCP2_WRITE_STREAM_FLAG_FIN)) q->fin_sent = q->write_shut = true;
  return net->packet >= room ? finish() : NGTCP2_ERR_WRITE_MORE;
}

namespace {

// --- what a server writes

std::string varint(std::uint64_t v) {
  std::string out;
  const int bytes = v < 64 ? 1 : v < 16384 ? 2 : v < (1u << 30) ? 4 : 8;
  for (int i = bytes - 1; i >= 0; --i) out += static_cast<char>(v >> (8 * i));
  out[0] = static_cast<char>(out[0] | (bytes == 1 ? 0 : bytes == 2 ? 0x40 : bytes == 4 ? 0x80 : 0xc0));
  return out;
}

std::string frame(std::uint64_t type, std::string_view payload) {
  return varint(type) + varint(payload.size()) + std::string(payload);
}

using Fields = std::vector<std::pair<std::string, std::string>>;

// A QPACK field section of literals, which can hold what no proper encoder would write.
std::string section(const Fields &fields) {
  const auto prefixed = [](std::string &out, unsigned char first, int bits, std::string_view s) {
    const std::size_t most = (1u << bits) - 1;
    std::size_t n = s.size();
    out += static_cast<char>(first | std::min(n, most));
    if (n >= most) {
      for (n -= most; n >= 128; n >>= 7) out += static_cast<char>(128 | (n & 127));
      out += static_cast<char>(n);
    }
    out += s;
  };
  std::string out(2, '\0');
  for (const auto &[name, value] : fields) {
    prefixed(out, 0x20, 3, name);
    prefixed(out, 0x00, 7, value);
  }
  return out;
}

std::string blob(const Fields &fields) {
  std::string out;
  for (const auto &[name, value] : fields) out.append(name).append("\n").append(value).append("\n");
  return out;
}

// --- what the client is asked to do

struct Session;

// A body producer, which does what `plan` says, a byte for each call.
struct Producer {
  Session *session;
  std::size_t request;
  std::string plan, chunk;
  std::size_t at = 0;
  bool gone = false;
};
std::ptrdiff_t produce(void *env, const char **out);

enum class Sent { start, body, trailers };       // what the server has sent of a response

struct Request {
  std::int64_t sid = -1;
  bool buffered = false, head = false, tunnel = false, freed = false;
  std::string body;                 // all that the client has supplied for it
  bool whole = false;               // and there is no more
  std::string trailers;
  Fields head_fields;               // those of the request
  std::unique_ptr<Producer> producer;
  std::string got;                  // the part of the response's body that was read
  // The response as it has to come out, as long as `known`.
  bool known = true, ended = false, encoded = false;
  bool bad = false;                 // a section of it breaks the rules
  bool answered = false;            // a section has been sent
  bool cut = false, refused = false;   // it was reset before its end, and as unprocessed
  std::size_t cap = 0;              // the most of its body that may be kept, 0 = no limit
  std::optional<std::pair<long, std::string>> first;   // the head, as first shown
  Sent sent = Sent::start;
  long status = 0;
  Fields fields, end_fields;
  std::string data;
  std::optional<std::size_t> length;
};

enum class Uni { unused, control, critical, other, raw };

struct Session {
  Network network;
  H3Conn *c = new H3Conn;
  bool split;
  Slices slices;
  std::vector<Request> requests;
  std::string log;                  // everything that the client gets to see
  bool bound = false;
  bool may_fail = false;            // the server has broken the rules of the connection
  std::array<Uni, 3> unis{Uni::unused, Uni::unused, Uni::unused};
  bool control_open = false, settings_sent = false;
  std::set<std::uint64_t> critical;
  std::int64_t goaway = std::numeric_limits<std::int64_t>::max();
  bool must_fail = false;           // in a way that the client has to notice
  std::optional<bool> connects;     // what its SETTINGS say about Extended CONNECT
  int settlings = 0;
  int oddities = 0;                 // nghttp3 ends a connection with too many of them
  // What has not been delivered yet: whatever goes to one stream at a time is one piece,
  // unless `split`.
  std::int64_t pending_sid = -1;
  std::string pending;

  Session(std::string_view input, bool cut) : split(cut), slices(input) {
    net = &network;
    network.c = c;
    c->conn = network.handle();
    c->authority = "a.test";
    c->last_io = c->heard = network.clock;
  }
  ~Session() {
    navi_h3_close(c);
    net = nullptr;
  }

  void note(std::string_view what, long long n, std::string_view data = {}) {
    log.append(what).append(" ").append(std::to_string(n)).append(" ").append(data).append("\n");
  }

  void check() {
    if (c->failed) {
      FUZZ_CHECK(may_fail, std::string("the connection failed without a cause: ") + c->fail_msg);
      return;
    }
    if (!bound) return;
    const bool settled = network.events.empty() && pending.empty();
    FUZZ_CHECK(!settled || !must_fail, "a critical stream has ended, and the connection goes on");
    if (settled && connects)
      FUZZ_CHECK(navi_h3_peer_allows_connect(c) == *connects, "another SETTINGS_ENABLE_CONNECT_PROTOCOL");
    if (settled && goaway != std::numeric_limits<std::int64_t>::max()) {
      FUZZ_CHECK(!navi_h3_accepts(c), "a request may start after a GOAWAY");
      for (const Request &r : requests)
        FUZZ_CHECK(r.sid < goaway || !find_stream(c, r.sid) || navi_h3_stream_done(c, r.sid),
                   "a request that the GOAWAY has refused goes on");
    }
    FUZZ_CHECK(network.credited == network.received, "credit of the connection leaked");
    FUZZ_CHECK(!settings_sent || !network.events.empty() || !pending.empty() ||
                 navi_h3_peer_settings_seen(c), "the SETTINGS of the server were overlooked");
    for (const Request &r : requests) {
      const Stream *s = find_stream(c, r.sid);
      if (!s) continue;
      FUZZ_CHECK(s->resp_headers.size() <= kFieldCap && s->resp_trailers.size() <= kFieldCap,
                 "fields over the cap");
      if (r.buffered)
        FUZZ_CHECK(s->body.size() <= (r.encoded || !r.known ? kEncodedCap : kBodyCap), "body over the cap");
      FUZZ_CHECK(!r.cap || s->body.size() <= r.cap, "a body that nobody wants is kept");
      const Quic *q = network.find(r.sid);
      FUZZ_CHECK(!q || !q->stop_received || s->write_shut, "the refusal of a body was overlooked");
      if (q && !q->stop_sent && !s->too_large)
        FUZZ_CHECK(q->credited + (r.buffered ? 0 : s->body.size()) == q->received,
                   "credit of a stream leaked");
    }
  }

  // Let the client take what has come, in cycles of its own.
  void service() {
    if (split) {                    // look at the client after every piece
      std::deque<Event> all = std::exchange(network.events, {});
      for (; !all.empty() && !c->failed; all.pop_front()) {
        network.events.push_back(std::move(all.front()));
        navi_h3_service(c);
        for (Request &r : requests) glance(r);
      }
    }
    while (!network.events.empty() && !c->failed) navi_h3_service(c);
    network.events.clear();
    check();
  }

  // The head of a response does not change any more once the client shows it.
  void glance(Request &r) {
    const Stream *s = find_stream(c, r.sid);
    long status = 0;
    int ready = 0;
    std::size_t len = 0;
    char none;
    if (!s || navi_h3_response_headers(c, r.sid, &status, &none, 0, &len, &ready) != 0 || !ready)
      return;
    if (!r.first) r.first.emplace(status, s->resp_headers);
    FUZZ_CHECK(r.first->first == status && r.first->second == s->resp_headers,
               "a part of the header section passes for the whole");
  }

  // Before there is a session, navi keeps what comes, up to a limit.
  std::string take_pending() {
    if (!bound && network.received + pending.size() > kPreBindMaxBytes) may_fail = true;
    return std::exchange(pending, {});
  }

  void deliver() {
    if (pending_sid < 0 || pending.empty()) return;
    Quic &q = network.streams[pending_sid];
    if (pending_sid & 2) {          // opened by the server: navi never writes on it
      q.uni = q.write_shut = q.fin_acked = true;
    }
    const std::string all = take_pending();
    for (std::size_t at = 0; at < all.size();) {
      const std::size_t n = split ? slices.next(all.size() - at) : all.size();
      const auto from = all.begin() + static_cast<std::ptrdiff_t>(at);
      network.events.push_back(
        {Event::data, pending_sid, Bytes(from, from + static_cast<std::ptrdiff_t>(n))});
      at += n;
    }
    service();
  }

  // Whether the server may send `n` more bytes on a stream.
  bool room(std::int64_t sid, std::size_t n) {
    const Quic &q = network.streams[sid];
    const std::size_t waiting = pending_sid == sid ? pending.size() : 0;
    return q.received - q.credited + waiting + n <= ((sid & 2) ? kUniWindow : kRequestWindow);
  }

  void serve(std::int64_t sid, std::string_view bytes) {
    if (sid != pending_sid) deliver();
    pending_sid = sid;
    pending += bytes;
  }

  void event(Event e) {
    deliver();
    network.events.push_back(std::move(e));
    service();
  }

  void fin(std::int64_t sid) {
    // With the last data, or in a frame of its own.
    if (sid == pending_sid && !pending.empty() && !split) {
      Quic &q = network.streams[sid];
      if (sid & 2) q.uni = q.write_shut = q.fin_acked = true;
      const std::string all = take_pending();
      network.events.push_back({Event::data, sid, Bytes(all.begin(), all.end()), true});
      service();
      return;
    }
    if (sid & 2) {
      Quic &q = network.streams[sid];
      q.uni = q.write_shut = q.fin_acked = true;
    }
    event({Event::data, sid, {}, true});
  }

  bool bind() {
    deliver();
    bound = true;
    if (c->failed || start_session(c) != 0) {
      FUZZ_CHECK(may_fail, std::string("no session: ") + navi_h3_last_error());
      return false;
    }
    check();
    return true;
  }

  void flush() {
    deliver();
    for (int i = 0; i < 100; ++i) {
      if (navi_h3_flush(c) != 0) break;
      if (navi_h3_timeout_ms(c) != 0) break;
      if (navi_h3_handle_timeout(c) != 0) break;   // a producer that was paused goes on
    }
    service();
  }

  // The server takes and acknowledges everything: all that the client was given is out then,
  // and it keeps no copy.
  void settle() {
    deliver();
    if (++settlings > 30) return;     // each reads all that was sent: a long script would take minutes
    for (const Request &r : requests)
      event({Event::window, r.sid, {}, false, 1 << 20});
    flush();
    if (c->failed) return;
    for (const Request &r : requests) {
      const Stream *s = find_stream(c, r.sid);
      const Quic *q = network.find(r.sid);
      if (!s || !q || q->reset || q->stop_received) continue;
      FUZZ_CHECK(check_request(r) == r.body || (r.producer && over(*s)), "an upload stalls");
      if (r.whole && !(r.producer && over(*s)))
        FUZZ_CHECK(q->fin_sent, "the end of a request stays behind");
      FUZZ_CHECK(!r.producer || r.whole || over(*s), "a producer is asked no more");
      if (std::uint64_t queued = 0, written = 0;
          r.tunnel && navi_h3_tunnel_progress(c, r.sid, &queued, &written) == 0)
        FUZZ_CHECK(written == r.body.size() && queued == written, "a send never counts as written");
    }
    // First all but one byte, which has to stay readable.
    for (const Request &r : requests)
      if (const Quic *q = network.find(r.sid); q && q->acked + 1 < q->sent.size())
        event({Event::ack, r.sid, {}, false, q->sent.size() - q->acked - 1});
    for (const auto &[sid, q] : network.streams)
      if (!q.closed) network.still_readable(q);
    for (const Request &r : requests) event({Event::ack, r.sid, {}, false, UINT64_MAX});
    for (const Request &r : requests)
      if (const Stream *s = find_stream(c, r.sid); s && !c->failed && !network.streams[r.sid].reset)
        FUZZ_CHECK(s->out.empty(), "a body is kept though it was acknowledged");
  }

  void free(Request &r) {
    navi_h3_stream_free(c, r.sid);
    r.freed = true;
    if (r.producer) r.producer->gone = true;
  }

  // --- the server

  void headers(Request &r, Fields fields, bool trailers) {
    if (r.ended) return;
    if (r.sent == Sent::trailers) may_fail = true;
    const bool was_known = r.known;
    if (was_known && r.sid < goaway) r.answered = true;
    // Which of them break the rules (RFC 9114 4.2, 4.3) on their own.
    Fields plain;
    std::size_t size = 0;
    bool malformed = false;
    for (std::size_t i = 0; i < fields.size(); ++i) {
      const auto &[name, value] = fields[i];
      size += name.size() + value.size() + 32;
      if (name.size() > 200 || value.size() > 60'000) r.known = false;   // nghttp3's limits
      if (i == 0 && !trailers) continue;                                 // :status
      static const std::set<std::string> special{
        "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te"};
      if (special.contains(name) || name.starts_with(':')) r.known = false;
      if (name.empty() || std::ranges::any_of(name, [](unsigned char ch) {
            return ch <= ' ' || ch == ':' || ch >= 0x7f || (ch >= 'A' && ch <= 'Z');
          }) || value.find_first_of(std::string_view{"\r\n\0", 3}) != std::string::npos)
        malformed = true;
      plain.emplace_back(name, value);
    }
    if (malformed && was_known) r.bad = true;
    if (malformed || size > kFieldCap) r.known = false;
    if (trailers) {
      if (r.sent == Sent::start) r.known = false;        // no :status
      // A tunnel that is open has no trailers.
      if (r.tunnel) may_fail = true;
      r.end_fields = std::move(plain);
      r.sent = Sent::trailers;
    } else if (r.sent != Sent::start) {
      r.known = false;                                   // :status in trailers
      if (r.tunnel) may_fail = true;
      r.sent = Sent::trailers;
    } else {
      const std::string &status = fields[0].second;
      if (status.size() != 3 || status[0] < '1' || status.find_first_not_of("0123456789") != std::string::npos) {
        r.bad = r.bad || was_known;
        r.known = false;
        return;
      }
      if (status[0] == '1') return;      // its fields are not the response's
      r.status = std::stol(status);
      r.sent = Sent::body;
      for (const auto &[name, value] : plain) {
        if (name == "content-encoding") r.encoded = true;
        if (name != "content-length") continue;
        if (r.status == 204 || r.length || value.empty() || value.size() > 9 ||
            value.find_first_not_of("0123456789") != std::string::npos) {
          r.known = false;
          break;
        }
        r.length = std::stoul(value);
      }
      r.fields = std::move(plain);
    }
  }

  void data(Request &r, std::string_view bytes) {
    if (r.ended) return;
    if (r.sent != Sent::body) may_fail = true;
    if (!bytes.empty() && (r.head || r.status == 204 || r.status == 304)) r.known = false;
    r.data += bytes;
  }

  // --- the client

  // Whether the client has seen a GOAWAY in bytes of which the model knows nothing.
  bool raw_goaway() const { return c->goaway && std::ranges::count(unis, Uni::raw) > 0; }

  // Whether how much of the body is there has nothing to do with the split. nghttp3 refuses
  // the piece with which there is more than was declared, whatever size that piece has.
  bool comparable(const Request &r) {
    const Stream *s = find_stream(c, r.sid);
    return !s || s->content_length < 0 ||
           (r.known && r.data.size() <= static_cast<std::size_t>(s->content_length));
  }

  // What the client is told about a request, and whether that is right.
  void look(Request &r) {
    const Stream *s = find_stream(c, r.sid);
    if (!s) return;
    const int large = navi_h3_stream_too_large(c, r.sid);
    note("done", navi_h3_stream_done(c, r.sid));
    note("reset", navi_h3_stream_reset(c, r.sid));
    note("rejected", navi_h3_stream_rejected(c, r.sid));
    note("began", navi_h3_stream_began(c, r.sid));
    note("malformed", navi_h3_stream_malformed(c, r.sid));
    const int mismatch = navi_h3_stream_length_mismatch(c, r.sid);
    if (comparable(r)) {
      note("mismatch", mismatch);
      note("large", large);
    } else if (large == 2 || !navi_h3_stream_reset(c, r.sid)) {   // else navi says "reset"
      note("refused", mismatch || large);          // it can be both: the first to show counts
    }
    const std::string body = r.got + s->body;
    if (!large && comparable(r)) note("body", s->status, body);
    FUZZ_CHECK(!r.known || large || r.data.starts_with(body), "a body that was not sent");
    const bool rejected = navi_h3_stream_rejected(c, r.sid);
    FUZZ_CHECK(!rejected || !r.answered || raw_goaway(), "a request that was answered counts as unprocessed");
    FUZZ_CHECK(!rejected || r.refused || r.sid >= goaway || raw_goaway(), "a request counts as unprocessed");
    if (!c->failed && r.bad)
      FUZZ_CHECK(large || mismatch || s->malformed || s->reset, "a malformed response is accepted");
    if (!c->failed && r.cut)
      FUZZ_CHECK(navi_h3_stream_done(c, r.sid) && (large || mismatch || s->malformed || s->reset),
                 "a response that was cut off passes for whole");
    if (!c->failed && r.known && !large && !mismatch && (!r.tunnel || !r.length) && comparable(r))
      FUZZ_CHECK(body == r.data, "a part of the body is missing");
    if (c->failed || !r.known || !r.ended || r.cut || raw_goaway() || r.tunnel || r.sid >= goaway) return;
    const bool bodyless = r.head || r.status == 204 || r.status == 304;
    FUZZ_CHECK(navi_h3_stream_done(c, r.sid), "the response has not ended");
    if (r.sent == Sent::start) {
      FUZZ_CHECK(s->malformed, "an end without a response is accepted");
      return;
    }
    FUZZ_CHECK(!s->reset && !s->malformed, "a good response is refused");
    if (r.length && *r.length != r.data.size() && !bodyless) {
      FUZZ_CHECK(s->length_mismatch || large, "a body of the wrong length is accepted");
      return;
    }
    FUZZ_CHECK(!s->length_mismatch, "a body of the right length is refused");
    FUZZ_CHECK(s->status == r.status, "another status");
    FUZZ_CHECK(s->resp_headers == blob(r.fields), "other header fields");
    if (r.buffered && r.data.size() > (r.encoded ? kEncodedCap : kBodyCap)) {
      FUZZ_CHECK(large == 1, "a body over the cap is accepted");
      return;
    }
    FUZZ_CHECK(large == 0, "a body within the cap is refused");
    FUZZ_CHECK(s->resp_trailers == blob(r.end_fields), "other trailers");
    FUZZ_CHECK(body == r.data, "another body");
  }

  void submit(Cursor &cur) {
    if (network.streams_left == 0 && std::ranges::all_of(requests, &Request::freed))
      FUZZ_CHECK(!navi_h3_accepts(c), "a request may start though the server takes no more streams");
    if (requests.size() >= 12 || !navi_h3_accepts(c)) return;
    const unsigned how = cur.byte();
    Request r;
    const bool upload = (how & 3) == 1;
    r.tunnel = (how & 3) == 2;
    r.head = !r.tunnel && (how & 4);
    const char *method = r.head ? "HEAD" : upload ? "PUT" : "GET";
    const char *fields = (how & 8) ? "x-a\nb\nx-c\n\n" : nullptr;
    if (r.tunnel) {
      r.sid = navi_h3_open_connect(c, "/ws", fields, "websocket");
    } else if (upload) {
      r.sid = navi_h3_upload_open(c, method, "/up", fields);
    } else {
      r.buffered = how & 16;
      const unsigned long long cap = (how & 128) ? 0 : 1;
      if (how & 32) r.trailers = "x-t\nu\n";
      if (how & 64) {
        r.producer = std::make_unique<Producer>();
        r.producer->session = this;
        r.producer->request = requests.size();
        r.producer->plan = cur.bytes(cur.byte() % 16);
      } else {
        r.body.assign(cur.byte() * 32, 'q');
        r.whole = true;
      }
      if (!cap) r.buffered = false;
      r.sid = navi_h3_submit(c, method, "/", fields, r.body.data(), r.body.size(),
                             r.producer ? produce : nullptr, r.producer.get(),
                             r.trailers.c_str(), r.buffered, cap * kBodyCap, cap * kEncodedCap);
    }
    r.head_fields = {{":method", r.tunnel ? "CONNECT" : method}};
    if (r.tunnel) r.head_fields.emplace_back(":protocol", "websocket");
    for (const auto &f : Fields{{":scheme", "https"}, {":authority", "a.test"},
                                {":path", r.tunnel ? "/ws" : upload ? "/up" : "/"}})
      r.head_fields.push_back(f);
    if (fields) for (const auto &f : Fields{{"x-a", "b"}, {"x-c", ""}}) r.head_fields.push_back(f);
    note("open", r.sid);
    if (r.sid >= 0) requests.push_back(std::move(r));
  }

  void tunnel_send(Request &r, std::size_t n) {
    const std::string bytes(n, static_cast<char>('a' + r.body.size() % 26));
    if (r.producer || r.whole) return;
    const bool refused = network.streams[r.sid].stop_received;
    if (navi_h3_tunnel_send(c, r.sid, bytes.data(), n) == 0 && !refused) r.body += bytes;
    std::uint64_t queued = 0, written = 0;
    note("progress", navi_h3_tunnel_progress(c, r.sid, &queued, &written));
    note("queued", static_cast<long long>(queued));
    note("written", static_cast<long long>(written));
    FUZZ_CHECK(written <= queued, "more was written than was queued");
  }

  void finish(Request &r, bool trailers) {
    if (r.producer || r.whole || r.freed) return;
    if (r.tunnel) navi_h3_tunnel_close(c, r.sid);
    else {
      if (trailers) r.trailers = "x-t\nu\n";
      navi_h3_upload_finish(c, r.sid, r.trailers.c_str());
    }
    r.whole = true;
  }

  void read(Request &r, std::size_t most) {
    if (r.freed || r.buffered) return;
    Bytes buf = buffer(most);
    int eof = 0;
    const ngtcp2_ssize n =
      navi_h3_read_body(c, r.sid, reinterpret_cast<char *>(buf.data()), most, &eof);
    FUZZ_CHECK(n >= 0, "the stream is unknown");
    r.got.append(reinterpret_cast<const char *>(buf.data()), static_cast<std::size_t>(n));
    if (comparable(r)) {
      note("read", n);
      note("eof", eof);
    }
    check();
  }

  // As awaitHeaders in quic_common.nim: a small buffer first, then one that fits.
  void headers_of(Request &r, std::size_t cap) {
    long status = 0;
    int ready = 0;
    for (std::size_t size = cap, len = 0;; size = len) {
      Bytes buf = buffer(size);
      const int rv = navi_h3_response_headers(
        c, r.sid, &status, reinterpret_cast<char *>(buf.data()), size, &len, &ready);
      note("headers", rv);
      if (rv != 0 || !ready) return;
      if (len <= size) {
        note("fields", status, {reinterpret_cast<const char *>(buf.data()), len});
        break;
      }
    }
    for (std::size_t size = cap, len = 0;; size = len) {
      Bytes buf = buffer(size);
      if (navi_h3_response_trailers(c, r.sid, reinterpret_cast<char *>(buf.data()), size, &len) != 0)
        return;
      if (len <= size) {
        note("trailers", 0, {reinterpret_cast<const char *>(buf.data()), len});
        return;
      }
    }
  }

  // As finishH3Response: a buffered response, once it is over.
  void take(Request &r, std::size_t cap) {
    if (r.freed || !navi_h3_stream_done(c, r.sid)) return;
    look(r);
    if (navi_h3_stream_reset(c, r.sid) || navi_h3_stream_malformed(c, r.sid) ||
        navi_h3_stream_length_mismatch(c, r.sid) || navi_h3_stream_too_large(c, r.sid))
      return free(r);
    std::size_t sizes[3] = {cap, cap, cap};
    for (;;) {
      std::size_t len[3] = {0, 0, 0};
      long status = 0;
      Bytes buf[3] = {buffer(sizes[0]), buffer(sizes[1]), buffer(sizes[2])};
      const auto at = [&](int i) { return reinterpret_cast<char *>(buf[i].data()); };
      FUZZ_CHECK(navi_h3_take_response(c, r.sid, &status, at(0), sizes[0], &len[0], at(1),
                                       sizes[1], &len[1], at(2), sizes[2], &len[2]) == 0,
                 "the response is gone");
      if (len[0] <= sizes[0] && len[1] <= sizes[1] && len[2] <= sizes[2]) {
        for (int i = 0; i < 3; ++i) note("taken", status, {at(i), len[i]});
        break;
      }
      std::copy(len, len + 3, sizes);
    }
    r.freed = true;
    if (r.producer) r.producer->gone = true;
    FUZZ_CHECK(!find_stream(c, r.sid), "a response that was taken is still there");
  }

  // The fields of a section that the client has sent, unless it refers to the dynamic table.
  static std::optional<Fields> decode(std::string_view section) {
    if (section.empty() || section[0] != 0) return {};
    nghttp3_qpack_decoder *d = nullptr;
    nghttp3_qpack_stream_context *sc = nullptr;
    nghttp3_qpack_decoder_new(&d, 0, 0, nghttp3_mem_default());
    nghttp3_qpack_stream_context_new(&sc, 0, nghttp3_mem_default());
    const std::unique_ptr<nghttp3_qpack_decoder, QpackDecoderDeleter> own_d{d};
    const std::unique_ptr<nghttp3_qpack_stream_context, QpackContextDeleter> own_sc{sc};
    Fields out;
    for (;;) {
      nghttp3_qpack_nv nv{};
      std::uint8_t flags = 0;
      const nghttp3_ssize n = nghttp3_qpack_decoder_read_request(
        d, sc, &nv, &flags, reinterpret_cast<const std::uint8_t *>(section.data()), section.size(), 1);
      FUZZ_CHECK(n >= 0, "a field section that cannot be read was sent");
      section.remove_prefix(static_cast<std::size_t>(n));
      if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
        out.emplace_back(view(nv.name), view(nv.value));
        nghttp3_rcbuf_decref(nv.name);
        nghttp3_rcbuf_decref(nv.value);
      }
      if (flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL) return out;
    }
  }

  // What the server got of a request; returns the body.
  std::string check_request(const Request &r) {
    const Quic &q = network.streams[r.sid];
    std::string_view sent = q.sent;
    std::string body;
    int sections = 0;
    while (!sent.empty()) {
      std::uint64_t head[2];
      std::size_t used = 0;
      for (auto &v : head) {
        if (used >= sent.size()) { used = sent.size() + 1; break; }
        const auto first = static_cast<unsigned char>(sent[used]);
        const std::size_t n = std::size_t{1} << (first >> 6);
        v = first & 0x3f;
        if (used + n > sent.size()) { used = sent.size() + 1; break; }
        for (std::size_t i = 1; i < n; ++i) v = v << 8 | static_cast<unsigned char>(sent[used + i]);
        used += n;
      }
      if (used > sent.size()) break;          // the rest is not out yet
      sent.remove_prefix(used);
      const std::size_t n = std::min<std::uint64_t>(head[1], sent.size());
      if (head[0] == 0) body += sent.substr(0, n);
      else if (head[0] == 1) {
        if (n == head[1])
          if (const auto got = decode(sent.substr(0, n)))
            FUZZ_CHECK(*got == (sections == 0 ? r.head_fields : Fields{{"x-t", "u"}}),
                       "other fields than those of the request were sent");
        ++sections;
      }
      sent.remove_prefix(n);
      if (n < head[1]) { FUZZ_CHECK(!q.fin_sent, "the request ends within a frame"); break; }
    }
    FUZZ_CHECK(r.body.starts_with(body), "a request body that nobody supplied");
    if (!q.fin_sent) return body;
    FUZZ_CHECK(r.whole && body == r.body, "a request is ended with a part missing");
    FUZZ_CHECK(sections == (r.trailers.empty() ? 1 : 2), "the trailers of a request are missing");
    return body;
  }

  // As long as the connection has not failed, the next request works.
  void canary() {
    if (c->failed || c->goaway) return;
    network.streams_left += 1;
    network.first_window = 65536;
    FUZZ_CHECK(navi_h3_accepts(c), "the connection takes no request");
    const std::int64_t sid = navi_h3_submit(c, "GET", "/canary", nullptr, nullptr, 0, nullptr,
                                            nullptr, nullptr, 1, kBodyCap, kEncodedCap);
    FUZZ_CHECK(sid >= 0, "the next request cannot be submitted");
    flush();
    FUZZ_CHECK(!c->failed && network.streams[sid].fin_sent, "the next request is not sent");
    const std::string answer = frame(1, section({{":status", "103"}, {"x-early", "1"}})) +
                               frame(1, section({{":status", "200"}, {"x-a", "b"}})) +
                               frame(0, "can") + frame(0x21, "?") + frame(0, "ary");
    for (std::size_t at = 0; at < answer.size(); at += 7) {
      const std::string_view piece = std::string_view(answer).substr(at, 7);
      network.events.push_back({Event::data, sid, Bytes(piece.begin(), piece.end())});
    }
    event({Event::data, sid, {}, true});
    const Stream *s = find_stream(c, sid);
    FUZZ_CHECK(s && s->done && !s->reset && !s->malformed && !s->length_mismatch && !s->too_large,
               "the next response is refused");
    FUZZ_CHECK(s->status == 200 && s->body == "canary" && s->resp_headers == "x-a\nb\n",
               "the next response is wrong");
    navi_h3_stream_free(c, sid);
  }

  // Every stream is given up, and the server sees to its side.
  void wind_up() {
    for (Request &r : requests)
      if (!r.freed) free(r);
    flush();
    if (c->failed) return;
    for (const Request &r : requests) {
      const Quic &q = network.streams[r.sid];
      FUZZ_CHECK(q.closed || q.reset || q.fin_sent, "the server waits for the rest of a request");
      FUZZ_CHECK(q.closed || q.stop_sent || q.read_shut, "the server goes on with a response");
    }
    for (auto &[sid, q] : network.streams) {
      if (q.closed || (sid & 3) != 0) continue;
      if (!q.read_shut) network.events.push_back({Event::reset, sid, {}, false, 0x10c});
      network.events.push_back({Event::ack, sid, {}, false, UINT64_MAX});
    }
    service();
    FUZZ_CHECK(c->streams.empty(), "a stream is left");
    FUZZ_CHECK(c->held == 0, "memory counts as held for streams that are gone");
  }

  void run(Cursor cur);
};

std::ptrdiff_t produce(void *env, const char **out) {
  Producer &p = *static_cast<Producer *>(env);
  FUZZ_CHECK(!p.gone, "a producer is asked after its request");
  Session &s = *p.session;
  Request &r = s.requests[p.request];
  if (p.at >= p.plan.size()) {
    r.whole = true;
    return 0;
  }
  const unsigned what = static_cast<unsigned char>(p.plan[p.at++]);
  switch (what & 15) {
    case 0: r.known = false; return -1;                        // navi then resets the stream
    case 1: s.free(r); break;                                  // its caller has gone
    case 2: s.network.clock += 15 * NGTCP2_MILLISECONDS; break;
    case 3: s.free(s.requests[(what >> 4) % s.requests.size()]); break;
    case 4:                                                    // it uses the client as well
      FUZZ_CHECK(navi_h3_writing(s.c), "a request could be opened within a packet");
      navi_h3_flush(s.c);
      navi_h3_service(s.c);
      break;
  }
  p.chunk.assign(1 + (what >> 4) * 90, static_cast<char>('a' + p.at));
  if (p.gone) {               // and its memory with it: navi must not look at the chunk
    *out = std::make_unique<char[]>(p.chunk.size()).get();
    return static_cast<std::ptrdiff_t>(p.chunk.size());
  }
  r.body += p.chunk;
  *out = p.chunk.data();
  return static_cast<std::ptrdiff_t>(p.chunk.size());
}

void Session::run(Cursor cur) {
  const unsigned start = cur.byte();
  // Some of it may come with the datagram that completes the handshake.
  unsigned before = start & 7;
  network.streams_left = (start & 8) ? 3 : 100;
  constexpr std::uint64_t windows[] = {65536, 5000, 100, 0};
  network.first_window = windows[(start >> 4) & 3];
  if (start & 64) {                                            // as any real server does
    unis[0] = Uni::control;
    control_open = settings_sent = true;
    connects = (start & 128) != 0;
    serve(3, varint(0) + frame(4, (start & 128) ? varint(8) + varint(1) : ""));
  }
  const auto request = [&]() -> Request * {
    const unsigned i = cur.byte();
    return requests.empty() ? nullptr : &requests[i % requests.size()];
  };
  while (!cur.done()) {
    const unsigned byte = cur.byte(), flags = byte >> 5;
    unsigned op = byte & 31;
    const bool server_only = op == 1 || (op >= 8 && op <= 11);
    if (!bound && (before == 0 || !server_only) && !bind()) return;
    if (before > 0) --before;
    switch (op) {
      case 0: {                                                // anything, on a request's stream
        Request *r = request();
        const std::string bytes = cur.bytes(cur.byte());
        if (!r || r->ended || !room(r->sid, bytes.size()) || bytes.empty()) break;
        may_fail = true;
        r->known = false;
        serve(r->sid, bytes);
        break;
      }
      case 1: {                                                // and on one of the server's own
        const unsigned i = cur.byte() % 3;
        const std::string bytes = cur.bytes(cur.byte());
        if (network.streams[3 + 4 * i].read_shut || !room(3 + 4 * i, bytes.size())) break;
        may_fail = true;
        if (unis[i] == Uni::control) connects.reset();
        unis[i] = Uni::raw;
        serve(3 + 4 * i, bytes);
        break;
      }
      case 2: case 3: case 27: {                               // a section that decodes
        Request *r = request();
        const unsigned what = cur.byte();
        constexpr const char *statuses[] = {"200", "103", "204", "304", "500", "99", "2x0", "100"};
        const bool trailers = what & 8;
        Fields fields;
        if (!trailers) fields.emplace_back(":status", statuses[what & 7]);
        if ((what & 16) && !trailers) {
          const unsigned n = cur.byte();
          fields.emplace_back("content-length", std::to_string(n * 16));
        }
        if (what & 64) fields.emplace_back("content-encoding", "gzip");
        if (what & 32) {
          std::string name = cur.bytes(cur.byte() & 15), value = cur.bytes(cur.byte() & 31);
          fields.emplace_back(std::move(name), std::move(value));
        }
        if (what & 128) fields.emplace_back("x-last", "1");
        const std::string wire = frame(1, section(fields));
        if (!r || r->ended || !room(r->sid, wire.size())) break;
        if (fields.empty()) r->known = r->known && r->sent == Sent::body;
        headers(*r, std::move(fields), trailers);
        serve(r->sid, wire);
        if (flags & 1) { r->ended = true; fin(r->sid); }
        break;
      }
      case 4: case 28: {                                       // DATA
        Request *r = request();
        const unsigned letter = cur.byte(), n = cur.byte() * ((flags & 2) ? 64 : 1);
        const std::string bytes(n, static_cast<char>(letter));
        if (!r || r->ended || !room(r->sid, n + 16)) break;
        data(*r, bytes);
        serve(r->sid, frame(0, bytes));
        if (flags & 1) { r->ended = true; fin(r->sid); }
        break;
      }
      case 5:
        if (Request *r = request(); r && !r->ended) { r->ended = true; fin(r->sid); }
        break;
      case 6:
        if (Request *r = request()) {
          const unsigned code = 0x100 + cur.byte() % 20;
          if (const Quic &q = network.streams[r->sid]; !q.closed && !q.reset_received) {
            r->refused = code == NGHTTP3_H3_REQUEST_REJECTED;
            r->cut = r->cut || !r->ended;
          }
          r->ended = true;
          event({Event::reset, r->sid, {}, false, code});
        }
        break;
      case 7:
        if (Request *r = request()) event({Event::stop, r->sid, {}, false, 0x10c});
        break;
      case 8: {                                                // the control stream: SETTINGS
        const unsigned i = cur.byte() % 3, pairs = cur.byte() % 8;
        std::string payload;
        std::set<unsigned> ids;
        bool connect = false;
        for (unsigned k = 0; k < pairs; ++k) {
          const unsigned id = cur.byte() % 64;
          // (2 to 5 are those of HTTP/2, which are forbidden here, and none may come twice.
          // ENABLE_CONNECT_PROTOCOL and H3_DATAGRAM are 0 or 1.)
          const std::uint64_t value = id == 8 || id == 0x33 ? cur.byte() & 1
                                      : std::uint64_t{cur.byte()} << (cur.byte() % 48);
          if ((id >= 2 && id <= 5) || !ids.insert(id).second) may_fail = true;
          payload += varint(id) + varint(value);
          if (id == 8) connect = value != 0;
        }
        const std::int64_t sid = 3 + 4 * i;
        if (network.streams[sid].read_shut || !room(sid, 200)) break;
        std::string wire;
        if (unis[i] == Uni::unused) {
          if (control_open) may_fail = true;
          control_open = true;
          unis[i] = Uni::control;
          wire = varint(0);
        } else may_fail = may_fail || unis[i] != Uni::other;
        serve(sid, wire + frame(4, payload));
        if (unis[i] == Uni::control && !settings_sent) connects = connect;
        if (unis[i] == Uni::control) settings_sent = true;
        break;
      }
      case 9: case 10: {                                       // GOAWAY, or a frame to ignore
        const unsigned id = cur.byte(), n = cur.byte();
        int i = 0;
        while (i < 3 && unis[i] != Uni::control) ++i;
        if (i == 3 || !room(3 + 4 * i, 300)) break;
        if (op == 10) {
          ++oddities;
          serve(3 + 4 * i, frame(0x21 + 31 * id, std::string(n, '?')));
          break;
        }
        ++oddities;
        const std::int64_t last = (flags & 1) ? id : 4 * (id % 16);
        if (last % 4 != 0 || last > goaway) may_fail = true;
        if (pending_sid != 3 + 4 * i) deliver();    // what came before it
        goaway = std::min(goaway, last);
        serve(3 + 4 * i, frame(7, varint(last)));
        break;
      }
      case 11: {                                               // another stream of the server's
        const unsigned i = cur.byte() % 3, type = cur.byte();
        const std::string bytes(cur.byte() * ((flags & 2) ? 512 : 1), static_cast<char>(type));
        const std::int64_t sid = 3 + 4 * i;
        if (network.streams[sid].read_shut) break;
        if (flags & 1) {                                       // or its end
          if (unis[i] != Uni::other && unis[i] != Uni::unused) may_fail = true;
          if (flags & 4) {
            event({Event::reset, sid, {}, false, 0x100});
            network.streams[sid].read_shut = true;
          } else fin(sid);
          must_fail = unis[i] == Uni::control || unis[i] == Uni::critical;
          check();
          break;
        }
        if (!room(sid, bytes.size() + 8)) break;
        if (unis[i] == Uni::unused) {
          unis[i] = type <= 3 ? Uni::critical : Uni::other;
          // A push, a second stream of a kind, a control stream without SETTINGS; and what
          // the QPACK streams carry would have to fit this client.
          if (type <= 1 || !critical.insert(type).second || !bytes.empty())
            may_fail = may_fail || type <= 3;
          if (type == 0) control_open = true;
          ++oddities;
          serve(sid, varint(type) + bytes);
        } else {
          if (unis[i] != Uni::other) may_fail = true;
          if (unis[i] == Uni::control && !bytes.empty()) unis[i] = Uni::raw;
          serve(sid, bytes);
        }
        break;
      }
      case 12: {                                               // any field section
        Request *r = request();
        const std::string bytes = cur.bytes(cur.byte());
        if (!r || r->ended || !room(r->sid, bytes.size() + 16)) break;
        may_fail = true;
        r->known = false;
        serve(r->sid, frame(1, ((flags & 1) ? std::string(2, '\0') : std::string()) + bytes));
        break;
      }
      case 13: {                                               // a frame to ignore
        Request *r = request();
        const unsigned type = cur.byte(), n = cur.byte();
        if (!r || r->ended || !room(r->sid, n + 16)) break;
        ++oddities;
        serve(r->sid, frame(0x21 + 31 * type, std::string(n, '!')));
        break;
      }
      case 14: {                                               // more fields than navi takes
        Request *r = request();
        const unsigned n = cur.byte() % 24, size = cur.byte() * 300;
        Fields fields;
        if (flags & 1) fields.emplace_back(":status", "200");
        for (unsigned k = 0; k < n; ++k) fields.emplace_back("x-big", std::string(size, 'v'));
        if (fields.empty()) break;
        const std::string wire = frame(1, section(fields));
        if (!r || r->ended || !room(r->sid, wire.size())) break;
        headers(*r, std::move(fields), !(flags & 1));
        serve(r->sid, wire);
        break;
      }
      default: {                                               // the client acts
        deliver();
        if (op == 15 || op == 29) { submit(cur); break; }
        if (op == 16) { flush(); break; }
        if (op == 30) { settle(); break; }
        Request *r = request();
        if (op == 31) {                                        // a packet is lost, time passes
          for (const auto &[sid, q] : network.streams)
            if (!q.closed) network.still_readable(q);
          network.clock += NGTCP2_MILLISECONDS * 5;
          break;
        }
        if (!r) break;
        const unsigned n = cur.byte();
        switch (op) {
          case 17: tunnel_send(*r, n * 32); break;
          case 18: finish(*r, flags & 1); break;
          case 19: read(*r, n * 16); break;
          case 20: if (!r->freed) headers_of(*r, n); break;
          case 21: take(*r, n); break;
          case 22: if (!r->freed) free(*r); break;
          case 23: event({Event::ack, r->sid, {}, false, (flags & 1) ? UINT64_MAX : n * 8ull}); break;
          case 24: event({Event::window, r->sid, {}, false, n * 64ull}); break;
          case 25:                      // nobody wants the body any more, says the head
            if (const Stream *s = find_stream(c, r->sid); s && s->headers_done && r->buffered &&
                navi_h3_stream_skim(c, r->sid, 1 + n * 8ull) == 0) {
              r->known = false;
              r->cap = 1 + n * 8ull;
            }
            break;
          case 26: if (!r->freed) { look(*r); note("pending", navi_h3_upload_pending(c, r->sid)); } break;
        }
        break;
      }
    }
    if (oddities > 500) may_fail = true;
    if (!network.events.empty()) service();
  }
  if (!bound && !bind()) return;
  flush();
  for (Request &r : requests)
    if (!r.freed) { look(r); headers_of(r, 100); }
  canary();
  wind_up();
  for (const Request &r : requests) check_request(r);
  for (const auto &[sid, q] : network.streams) note("sent", sid, q.sent);
  note("failed", c->failed, c->fail_msg);
}

}  // namespace

void fuzz_one(std::string_view input) {
  std::string seen;
  for (const bool split : {false, true}) {
    Session s(input, split);
    s.run({input});
    if (!split) { seen = std::move(s.log); continue; }
    if (s.log == seen) return;
    const auto at = std::ranges::mismatch(seen, s.log).in1 - seen.begin();
    const auto line = at == 0 ? 0 : seen.rfind('\n', static_cast<std::size_t>(at) - 1) + 1;
    std::fprintf(stderr, "in one piece: %.200s\nin many:      %.200s\n", seen.c_str() + line,
                 s.log.c_str() + line);
    FUZZ_CHECK(false, "the split changes the result");
  }
}
