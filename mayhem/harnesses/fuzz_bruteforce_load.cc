// Fuzz the brute-force index deserializer: BruteforceSearch<float>::loadIndex(std::istream&),
// then search / remove / add / save on the loaded index through the public API.
// Input: byte0 picks the space (L2 / inner product), byte1 the dimension (1..16), the rest is
// the index file as written by BruteforceSearch::saveIndex.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "hnswlib/hnswlib.h"

static void Exercise(hnswlib::SpaceInterface<float> *space, size_t dim, const std::string &blob) {
  // The blob goes straight to loadIndex: it trusts every header field (maxelements,
  // size_per_element, cur_element_count), and those unchecked reads/allocations are the target.
  hnswlib::BruteforceSearch<float> index(space);
  std::istringstream in(blob, std::ios::binary);
  index.loadIndex(in, space);

  std::vector<float> q(dim);
  for (size_t i = 0; i < dim; i++) q[i] = static_cast<float>(i) * 0.5f + 1.0f;
  // searchKnn's documented precondition is k <= element count (it asserts it).
  size_t k = index.cur_element_count < 5 ? index.cur_element_count : 5;
  if (k == 0) return;
  auto res = index.searchKnnCloserFirst(q.data(), k);
  if (!res.empty()) index.removePoint(res[0].second);
  k = index.cur_element_count < 3 ? index.cur_element_count : 3;
  (void)index.searchKnnNoExceptions(q.data(), k);
  if (index.cur_element_count < index.maxelements_)
    (void)index.addPointNoExceptions(q.data(), 1000);
  k = index.cur_element_count < 3 ? index.cur_element_count : 3;
  (void)index.searchKnnNoExceptions(q.data(), k);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return -1;
  size_t dim = 1 + (data[1] % 16);
  std::string blob(reinterpret_cast<const char *>(data + 2), size - 2);
  try {
    if (data[0] % 2 == 0) {
      hnswlib::L2Space sp(dim);
      Exercise(&sp, dim, blob);
    } else {
      hnswlib::InnerProductSpace sp(dim);
      Exercise(&sp, dim, blob);
    }
  } catch (const std::exception &) {
    // the library reports bad input by throwing std::runtime_error / std::bad_alloc
  }
  return 0;
}
