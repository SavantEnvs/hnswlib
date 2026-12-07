// Fuzz HierarchicalNSW::searchStopConditionClosest with the stop conditions in stop_condition.h:
// MultiVectorSearchStopCondition over MultiVectorL2Space / MultiVectorInnerProductSpace (vector +
// trailing doc id), and EpsilonSearchStopCondition over an L2Space index.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hnswlib/hnswlib.h"

typedef unsigned int docidtype;

static void MultiVector(FuzzedDataProvider &fdp, hnswlib::BaseMultiVectorSpace<docidtype> &space,
                        size_t dim) {
  size_t n = fdp.ConsumeIntegralInRange<size_t>(1, 48);
  size_t M = fdp.ConsumeIntegralInRange<size_t>(2, 32);
  hnswlib::HierarchicalNSW<float> index(&space, n, M, fdp.ConsumeIntegralInRange<size_t>(1, 200),
                                        fdp.ConsumeIntegral<uint16_t>());
  std::vector<char> point(space.get_data_size());
  for (size_t i = 0; i < n && fdp.remaining_bytes() > 0; i++) {
    float *vec = reinterpret_cast<float *>(point.data());
    for (size_t j = 0; j < dim; j++) vec[j] = fdp.ConsumeIntegralInRange<int>(-100, 100) / 10.0f;
    space.set_doc_id(point.data(), fdp.ConsumeIntegralInRange<docidtype>(0, 16));
    (void)index.addPointNoExceptions(point.data(), i);
  }
  int queries = fdp.ConsumeIntegralInRange<int>(1, 8);
  std::vector<float> q(dim);
  while (queries-- > 0) {
    for (auto &x : q) x = fdp.ConsumeIntegralInRange<int>(-100, 100) / 10.0f;
    hnswlib::MultiVectorSearchStopCondition<docidtype, float> stop(
        space, fdp.ConsumeIntegralInRange<size_t>(0, 20), fdp.ConsumeIntegralInRange<size_t>(0, 40));
    (void)index.searchStopConditionClosestNoExceptions(q.data(), stop);
  }
}

static void Epsilon(FuzzedDataProvider &fdp, size_t dim) {
  hnswlib::L2Space space(dim);
  size_t n = fdp.ConsumeIntegralInRange<size_t>(1, 48);
  hnswlib::HierarchicalNSW<float> index(&space, n, fdp.ConsumeIntegralInRange<size_t>(2, 32),
                                        fdp.ConsumeIntegralInRange<size_t>(1, 200),
                                        fdp.ConsumeIntegral<uint16_t>());
  std::vector<float> v(dim);
  for (size_t i = 0; i < n && fdp.remaining_bytes() > 0; i++) {
    for (auto &x : v) x = fdp.ConsumeIntegralInRange<int>(-100, 100) / 10.0f;
    (void)index.addPointNoExceptions(v.data(), i);
  }
  int queries = fdp.ConsumeIntegralInRange<int>(1, 8);
  while (queries-- > 0) {
    for (auto &x : v) x = fdp.ConsumeIntegralInRange<int>(-100, 100) / 10.0f;
    float eps = fdp.ConsumeIntegralInRange<int>(0, 4000) / 10.0f;
    size_t mn = fdp.ConsumeIntegralInRange<size_t>(0, 32);
    // EpsilonSearchStopCondition asserts min_num_candidates <= max_num_candidates (its contract).
    size_t mx = mn + fdp.ConsumeIntegralInRange<size_t>(0, 32);
    hnswlib::EpsilonSearchStopCondition<float> stop(eps, mn, mx);
    (void)index.searchStopConditionClosestNoExceptions(v.data(), stop);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  unsigned mode = fdp.ConsumeIntegralInRange<unsigned>(0, 2);
  size_t dim = fdp.ConsumeIntegralInRange<size_t>(1, 16);
  try {
    if (mode == 0) {
      hnswlib::MultiVectorL2Space<docidtype> space(dim);
      MultiVector(fdp, space, dim);
    } else if (mode == 1) {
      hnswlib::MultiVectorInnerProductSpace<docidtype> space(dim);
      MultiVector(fdp, space, dim);
    } else {
      Epsilon(fdp, dim);
    }
  } catch (const std::exception &) {
    // the library reports bad parameters by throwing std::runtime_error / std::bad_alloc
  }
  return 0;
}
