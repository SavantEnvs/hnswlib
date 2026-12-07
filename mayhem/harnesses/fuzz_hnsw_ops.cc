// Fuzz the HierarchicalNSW construction + mutation API as a sequence of operations:
// the constructor (fuzzed, unclamped M — the M cap path — ef_construction, seed,
// allow_replace_deleted), then addPoint / addPoint(replace_deleted) / markDelete / unmarkDelete /
// resizeIndex / setEf / searchKnn (optionally filtered) / saveIndex+loadIndex round trip.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <sstream>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hnswlib/hnswlib.h"

namespace {
class LabelFilter : public hnswlib::BaseFilterFunctor {
 public:
  explicit LabelFilter(unsigned mod) : mod_(mod ? mod : 1) {}
  bool operator()(hnswlib::labeltype id) override { return id % mod_ == 0; }
 private:
  unsigned mod_;
};

void ReadVec(FuzzedDataProvider &fdp, std::vector<float> &v) {
  for (auto &x : v) x = static_cast<float>(fdp.ConsumeIntegralInRange<int>(-64, 64)) / 4.0f;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  const unsigned kind = fdp.ConsumeIntegralInRange<unsigned>(0, 1);
  const size_t dim = fdp.ConsumeIntegralInRange<size_t>(1, 8);
  size_t max_elements = fdp.ConsumeIntegralInRange<size_t>(0, 64);
  const size_t M = fdp.ConsumeIntegral<size_t>();  // unclamped: reaches the M cap
  const size_t ef_c = fdp.ConsumeIntegralInRange<size_t>(0, 512);
  const size_t seed = fdp.ConsumeIntegral<uint32_t>();
  const bool replace = fdp.ConsumeBool();

  std::unique_ptr<hnswlib::SpaceInterface<float>> space;
  if (kind == 0)
    space.reset(new hnswlib::L2Space(dim));
  else
    space.reset(new hnswlib::InnerProductSpace(dim));

  try {
    std::unique_ptr<hnswlib::HierarchicalNSW<float>> index(
        new hnswlib::HierarchicalNSW<float>(space.get(), max_elements, M, ef_c, seed, replace));
    std::vector<float> v(dim);
    int ops = 0;
    while (fdp.remaining_bytes() > 0 && ops++ < 256) {
      switch (fdp.ConsumeIntegralInRange<int>(0, 8)) {
        case 0:
        case 1: {
          hnswlib::labeltype label = fdp.ConsumeIntegralInRange<hnswlib::labeltype>(0, 96);
          ReadVec(fdp, v);
          (void)index->addPointNoExceptions(v.data(), label, false);
          break;
        }
        case 2: {
          hnswlib::labeltype label = fdp.ConsumeIntegralInRange<hnswlib::labeltype>(0, 96);
          ReadVec(fdp, v);
          (void)index->addPointNoExceptions(v.data(), label, fdp.ConsumeBool());
          break;
        }
        case 3:
          (void)index->markDeleteNoExceptions(fdp.ConsumeIntegralInRange<hnswlib::labeltype>(0, 96));
          break;
        case 4:
          (void)index->unmarkDeleteNoExceptions(fdp.ConsumeIntegralInRange<hnswlib::labeltype>(0, 96));
          break;
        case 5:
          (void)index->resizeIndexNoExceptions(fdp.ConsumeIntegralInRange<size_t>(0, 96));
          break;
        case 6:
          index->setEf(fdp.ConsumeIntegralInRange<size_t>(0, 128));
          break;
        case 7: {
          size_t k = fdp.ConsumeIntegralInRange<size_t>(0, 32);
          ReadVec(fdp, v);
          if (fdp.ConsumeBool()) {
            LabelFilter f(fdp.ConsumeIntegralInRange<unsigned>(1, 4));
            (void)index->searchKnnNoExceptions(v.data(), k, &f);
          } else {
            (void)index->searchKnnCloserFirstNoExceptions(v.data(), k);
          }
          break;
        }
        case 8: {
          std::stringstream ss(std::ios::in | std::ios::out | std::ios::binary);
          if (!index->saveIndexNoExceptions(ss).ok()) break;
          std::unique_ptr<hnswlib::HierarchicalNSW<float>> loaded(
              new hnswlib::HierarchicalNSW<float>(space.get()));
          ss.seekg(0);
          if (loaded->loadIndexNoExceptions(ss, space.get(), 0).ok()) index.swap(loaded);
          break;
        }
      }
    }
  } catch (const std::exception &) {
    // the library reports bad parameters by throwing std::runtime_error / std::bad_alloc
  }
  return 0;
}
