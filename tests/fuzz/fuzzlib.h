// fuzzlib.nim for a target in C++: the input as a script, the pieces that data is cut into,
// and the two build modes, libFuzzer (-DNAVI_LIBFUZZER) and a program that replays files.
// A target defines `fuzz_one`, which ends the process with FUZZ_CHECK when something does
// not hold.
#ifndef NAVI_FUZZLIB_H
#define NAVI_FUZZLIB_H

#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>

#define FUZZ_CHECK(holds, why)                                                       \
  do {                                                                               \
    if (!(holds)) {                                                                  \
      std::fprintf(stderr, "%s:%d: %s [%s]\n", __FILE__, __LINE__,                   \
                   std::string(why).c_str(), #holds);                                \
      std::abort();                                                                  \
    }                                                                                \
  } while (0)

void fuzz_one(std::string_view input);

// Reads the input as a script.
struct Cursor {
  std::string_view data;
  std::size_t pos = 0;

  bool done() const { return pos >= data.size(); }

  // 0 once exhausted, so that even a short input makes a complete sequence.
  unsigned byte() { return done() ? 0 : static_cast<unsigned char>(data[pos++]); }

  // The next `n` bytes, or as many as are left.
  std::string bytes(std::size_t n) {
    n = std::min(n, data.size() - pos);
    pos += n;
    return std::string(data.substr(pos - n, n));
  }
};

// The sizes of pieces: mostly a few bytes, sometimes many.
struct Slices {
  std::uint32_t state;

  explicit Slices(std::string_view input) : state(2166136261u) {
    for (const unsigned char c : input) state = (state ^ c) * 16777619u;
  }

  std::size_t next(std::size_t left) {
    state = state * 1664525u + 1013904223u;
    const std::size_t r = state >> 16;
    constexpr std::size_t most[] = {1, 4, 32, 4096};
    return std::min(left, 1 + (r >> 2) % most[r & 3]);
  }
};

#ifdef NAVI_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  fuzz_one({reinterpret_cast<const char *>(data), size});
  return 0;
}
#else
#ifdef __SANITIZE_ADDRESS__
#include <sanitizer/lsan_interface.h>
#endif

// run.sh reads from NAVI_FUZZ_CURRENT which input was the last one.
inline void fuzz_replay(const std::filesystem::path &path) {
  if (const char *current = std::getenv("NAVI_FUZZ_CURRENT")) std::ofstream(current) << path.string();
  std::ifstream file(path, std::ios::binary);
  const std::string input{std::istreambuf_iterator<char>(file), {}};
  alarm(30);                                 // libFuzzer's -timeout is not there to help
  fuzz_one(input);
  alarm(0);
#ifdef __SANITIZE_ADDRESS__
  if (__lsan_do_recoverable_leak_check()) std::abort();      // at the end, it would be the last input's
#endif
}

int main(int argc, char **argv) {
  namespace fs = std::filesystem;
  int runs = 0;
  for (int i = 1; i < argc; ++i) {
    if (fs::is_directory(argv[i])) {
      for (const auto &entry : fs::recursive_directory_iterator(argv[i]))
        if (entry.is_regular_file()) { fuzz_replay(entry.path()); ++runs; }
    } else if (fs::exists(argv[i])) {
      fuzz_replay(argv[i]);
      ++runs;
    } else {
      std::fprintf(stderr, "no such input: %s\n", argv[i]);
      return 2;
    }
  }
  std::printf("replayed %d inputs\n", runs);
  return runs == 0 ? 2 : 0;
}
#endif

#endif
