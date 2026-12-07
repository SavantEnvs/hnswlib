// Fuzz the HNSW index deserializer: HierarchicalNSW<T>::loadIndexNoExceptions(std::istream&),
// then exercise the loaded graph through the public API (search, get, delete, add, save).
// Input: byte0 selects the space (L2 float / inner product float / L2 int), byte1 the dimension
// (1..16; the SIMD kernel is picked by dim), the rest is the index file as written by saveIndex.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <sstream>
#include <string>
#include <vector>

#include "hnswlib/hnswlib.h"

template <typename T>
static void Exercise(hnswlib::SpaceInterface<T> *space, size_t dim, const std::string &blob) {
  hnswlib::HierarchicalNSW<T> index(space);
  std::istringstream in(blob, std::ios::binary);
  hnswlib::Status st = index.loadIndexNoExceptions(in, space);
  if (!st.ok()) return;

  std::vector<T> q(dim);
  for (size_t i = 0; i < dim; i++) q[i] = static_cast<T>(i + 1);
  try {
    index.setEf(16);
    auto res = index.searchKnnCloserFirst(q.data(), 5);
    size_t n = index.getCurrentElementCount();
    for (auto &r : res) {
      auto v = index.template getDataByLabelNoExceptions<T>(r.second);
      (void)v;
    }
    if (!res.empty()) {
      (void)index.markDeleteNoExceptions(res[0].second);
      (void)index.searchKnnNoExceptions(q.data(), 3);
      (void)index.unmarkDeleteNoExceptions(res[0].second);
    }
    if (n < index.getMaxElements())
      (void)index.addPointNoExceptions(q.data(), static_cast<hnswlib::labeltype>(n + 1000));
    (void)index.searchKnnNoExceptions(q.data(), 3);
    std::ostringstream out(std::ios::binary);
    (void)index.saveIndexNoExceptions(out);
  } catch (const std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return -1;
  unsigned kind = data[0] % 3;
  size_t dim = 1 + (data[1] % 16);
  std::string blob(reinterpret_cast<const char *>(data + 2), size - 2);
  try {
    if (kind == 0) {
      hnswlib::L2Space sp(dim);
      Exercise<float>(&sp, dim, blob);
    } else if (kind == 1) {
      hnswlib::InnerProductSpace sp(dim);
      Exercise<float>(&sp, dim, blob);
    } else {
      hnswlib::L2SpaceI sp(dim);
      Exercise<int>(&sp, dim, blob);
    }
  } catch (const std::exception &) {
    // the library reports bad input by throwing std::runtime_error / std::bad_alloc
  }
  return 0;
}
