// Fuzz the zpp::bits native binary format decoder (zpp::bits::in) over a wide type set.
// The first input byte selects the archive option set (size prefix width / varint sizes / endianness);
// the rest is the archive. Every option set carries alloc_limit (a size prefix must not request
// unbounded allocations -- the library's own guard, see test_alloc_limit.cpp) and nesting_limit
// (the self-referencing `node` type would otherwise recurse without bound; test_nesting_limit.cpp).
// A successfully decoded object is re-serialized and decoded again; a failure there is a bug.
#include "zpp_bits.h"

#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

namespace {

struct inner
{
    std::uint16_t a;
    std::string s;
    std::optional<std::uint32_t> o;
    using serialize = zpp::bits::members<3>;
};

// Variant alternative whose default constructor is private (reached through zpp::bits::access).
struct private_string : std::string
{
    private_string(int i) : std::string(std::to_string(i)) {}

private:
    friend zpp::bits::access;
    private_string() = default;
};

struct node
{
    std::int32_t v;
    std::vector<node> kids;
    zpp::bits::optional_ptr<node> next; // nullable (a plain unique_ptr is always present on the wire)
    using serialize = zpp::bits::members<3>;
};

struct msg
{
    std::uint8_t b;
    std::int64_t q;
    double d;
    std::vector<std::uint32_t> vi;
    std::vector<std::string> vs;
    std::string s;
    std::u16string ws;
    std::map<std::string, inner> m;
    std::set<std::uint16_t> st;
    std::list<inner> l;
    std::deque<std::uint8_t> dq;
    std::unordered_map<std::uint32_t, std::string> um;
    std::variant<std::int32_t, std::string, inner, std::vector<std::uint8_t>, private_string> var;
    std::optional<inner> opt;
    std::unique_ptr<inner> up;
    std::shared_ptr<std::string> sp;
    std::tuple<std::uint8_t, std::string> tup;
    std::array<std::uint16_t, 4> arr;
    std::bitset<70> bs;
    zpp::bits::vint32_t vi32;
    zpp::bits::vsint64_t vs64;
    zpp::bits::vsize_t vsz;
    node tree;
    std::vector<std::byte> raw;
    std::unordered_set<std::int16_t> us;
    std::deque<inner> dqi;
    using serialize = zpp::bits::members<26>;
};

template <typename... Options>
void run(std::span<const std::byte> data)
{
    msg m{};
    zpp::bits::in in{data, Options{}...};
    if (zpp::bits::failure(in(m))) {
        return;
    }

    std::vector<std::byte> out;
    zpp::bits::out{out, Options{}...}(m).or_throw();
    msg m2{};
    zpp::bits::in{out, Options{}...}(m2).or_throw();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t * p, std::size_t n)
{
    if (n == 0) {
        return -1;
    }
    std::span<const std::byte> d{reinterpret_cast<const std::byte *>(p + 1), n - 1};
    using namespace zpp::bits;
    using limit = alloc_limit<(1 << 20)>;
    using depth = nesting_limit<64>;
    switch (p[0] % 4) {
    case 0: run<limit, depth>(d); break;
    case 1: run<size_varint, limit, depth>(d); break;
    case 2: run<endian::big, size2b, limit, depth>(d); break;
    case 3: run<size8b, limit, depth>(d); break;
    }
    return 0;
}
