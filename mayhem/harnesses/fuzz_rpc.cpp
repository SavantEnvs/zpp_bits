// Fuzz the zpp::bits rpc server dispatch: request id decode, binding lookup, argument tuple
// deserialization, return value serialization, and the opaque (raw remaining bytes) binding.
// The input is a stream of requests; the server serves until a request fails (at most 16).
#include "zpp_bits.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

using namespace zpp::bits::literals;

namespace {

int foo(int i, std::string s)
{
    return i ^ static_cast<int>(s.size());
}

std::string bar(std::vector<std::string> v, std::map<std::uint32_t, std::string> m)
{
    return v.empty() ? std::string{} : v[0] + std::to_string(m.size());
}

std::unique_ptr<std::string> baz(std::unique_ptr<std::string> s)
{
    return s;
}

std::variant<int, std::string> qux(std::optional<std::u16string> o, std::vector<std::byte> b)
{
    if (o) {
        return static_cast<int>(o->size());
    }
    return std::string(b.size(), 'x');
}

void nop() {}

int opaque(std::span<const std::byte> input)
{
    int i = 0;
    std::string s;
    if (zpp::bits::failure(zpp::bits::in{input, zpp::bits::alloc_limit<(1 << 20)>{}}(i, s))) {
        return -1;
    }
    // xor, not +: `i` is fuzzer-controlled, and a signed add here overflowed in the harness itself.
    return static_cast<int>(static_cast<unsigned>(i) ^ static_cast<unsigned>(s.size()));
}

using rpc = zpp::bits::rpc<zpp::bits::bind<foo, "foo"_sha256_int>,
                           zpp::bits::bind<bar, "bar"_sha256_int>,
                           zpp::bits::bind<baz, "baz"_sha256_int>,
                           zpp::bits::bind<qux, "qux"_sha256_int>,
                           zpp::bits::bind<nop, "nop"_sha256_int>,
                           zpp::bits::bind_opaque<opaque, "opaque"_sha256_int>>;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t * p, std::size_t n)
{
    std::span<const std::byte> d{reinterpret_cast<const std::byte *>(p), n};
    std::vector<std::byte> o;
    zpp::bits::in in{d, zpp::bits::alloc_limit<(1 << 20)>{}};
    zpp::bits::out out{o};
    rpc::server server{in, out};
    for (int i = 0; i < 16; ++i) {
        if (zpp::bits::failure(server.serve())) {
            break;
        }
    }
    return 0;
}
