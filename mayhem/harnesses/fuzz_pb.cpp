// Fuzz the zpp::bits protobuf wire decoder (pb protocol): tags/wire types, varint/zigzag, fixed32/64,
// length-delimited, packed and repeated fields, maps, nested and recursive messages, unknown-field
// skipping. alloc_limit and nesting_limit are the library's own guards against oversized length
// prefixes and deep nesting.
// Oracle beyond the sanitizers: decode -> encode must be a fixed point after one round
// (encode(decode(encode(x))) == encode(x)); a mismatch aborts.
#include "zpp_bits.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace {

// Protobuf enums are open int32 values; a fixed underlying type makes any decoded value valid.
enum kind_e : std::int32_t
{
    A = 0,
    B = 1,
    C = 2
};

struct phone
{
    std::string number;
    kind_e type;
    using serialize = zpp::bits::pb_protocol;
};

// Three nesting levels. A directly self-referencing pb message does not compile with clang 19
// (deduced return type used before definition in zpp_bits.h's pb visitor), so nesting is unrolled.
struct leaf
{
    zpp::bits::vint32_t depth;
    std::string tag;
    using serialize = zpp::bits::pb_protocol;
};

struct mid
{
    zpp::bits::vint32_t depth;
    std::vector<leaf> kids;
    using serialize = zpp::bits::pb_protocol;
};

struct rec
{
    zpp::bits::vint32_t depth;
    std::vector<mid> kids;
    leaf single;
    using serialize = zpp::bits::pb_protocol;
};

struct person
{
    std::string name;
    zpp::bits::vint32_t id;
    zpp::bits::vsint64_t z;
    std::uint32_t f32;
    std::uint64_t f64;
    double d;
    float f;
    bool flag;
    std::vector<phone> phones;
    std::vector<zpp::bits::vsint32_t> packed;
    std::vector<std::uint32_t> pfixed;
    std::vector<std::string> strs;
    std::map<std::string, phone> pm;
    std::vector<std::byte> raw;
    rec r;
    zpp::bits::pb_field<zpp::bits::vuint64_t, 20> far_field;
    std::map<zpp::bits::vint32_t, std::string> im;
    zpp::bits::vint64_t v64;
};

auto serialize(const person &) -> zpp::bits::protocol<zpp::bits::pb{}, 18>;

template <typename T>
std::vector<std::byte> encode(T & m)
{
    std::vector<std::byte> o;
    zpp::bits::out{o, zpp::bits::size_varint{}}(zpp::bits::unsized(m)).or_throw();
    return o;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t * p, std::size_t n)
{
    std::span<const std::byte> d{reinterpret_cast<const std::byte *>(p), n};
    person m{};
    zpp::bits::in in{d,
                     zpp::bits::size_varint{},
                     zpp::bits::alloc_limit<(1 << 20)>{},
                     zpp::bits::nesting_limit<64>{}};
    if (zpp::bits::failure(in(zpp::bits::unsized(m)))) {
        return 0;
    }

    auto first = encode(m);
    person m2{};
    zpp::bits::in{first, zpp::bits::size_varint{}}(zpp::bits::unsized(m2)).or_throw();
    auto second = encode(m2);
    if (first != second) {
        std::abort();
    }
    return 0;
}
