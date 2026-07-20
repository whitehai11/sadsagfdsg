#pragma once
// obstcate.h'den uyarlandi (snowapril namespace)
// OBFUSCATE("str") — affine cipher, compile-time random key (__TIME__ seed)
// Her derlemede farkli anahtar -> ayni binary'nin iki build'i bile farkli obfuscation

#include <array>

namespace snowapril {

    constexpr int DigitToInt(char c) { return c - '0'; }

    constexpr int RandomSeed() {
        return DigitToInt(__TIME__[7]) +
               DigitToInt(__TIME__[6]) * 10 +
               DigitToInt(__TIME__[4]) * 60 +
               DigitToInt(__TIME__[3]) * 600 +
               DigitToInt(__TIME__[1]) * 3600 +
               DigitToInt(__TIME__[0]) * 36000;
    }

    template <unsigned int a, unsigned int c, unsigned int seed, unsigned int Limit>
    struct LinearCongruentialEngine {
        enum { value = (a * LinearCongruentialEngine<a, c - 1, seed, Limit>::value + c) % Limit };
    };
    template <unsigned int a, unsigned int seed, unsigned int Limit>
    struct LinearCongruentialEngine<a, 0, seed, Limit> {
        enum { value = (a * seed) % Limit };
    };

    template <int N, int Limit>
    struct MetaRandom {
        enum { value = LinearCongruentialEngine<16807, N, RandomSeed(), Limit>::value };
    };

    template <int A, int B>
    struct ExtendedEuclidian {
        enum {
            d = ExtendedEuclidian<B, A % B>::d,
            x = ExtendedEuclidian<B, A % B>::y,
            y = ExtendedEuclidian<B, A % B>::x - (A / B) * ExtendedEuclidian<B, A % B>::y
        };
    };
    template <int A>
    struct ExtendedEuclidian<A, 0> {
        enum { d = A, x = 1, y = 0 };
    };

    constexpr std::array<int, 30> PrimeNumbers = {
        2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73,79,83,89,97,101,103,107,109,113
    };

    constexpr int positive_modulo(int a, int n) { return (a % n + n) % n; }

    template <typename Indexes, int A, int B>
    class MetaString;

    template <unsigned int... I, int A, int B>
    class MetaString<std::index_sequence<I...>, A, B> {
    public:
        constexpr MetaString(const char* str) : encrypted_buffer{ encrypt(str[I])... } {}
        inline const char* decrypt() {
            for (size_t i = 0; i < sizeof...(I); ++i)
                buffer[i] = decrypt_char(encrypted_buffer[i]);
            buffer[sizeof...(I)] = 0;
            return buffer;
        }
    private:
        constexpr int  encrypt(char c)      { return (A * (c) + B) % 127; }
        constexpr char decrypt_char(int c)  { return (char)positive_modulo((ExtendedEuclidian<127, A>::y) * (c - B), 127); }
        char buffer[sizeof...(I) + 1]{};
        int  encrypted_buffer[sizeof...(I)];
    };
}

// Kullanim: OBFUSCATE("hello") -> const char* (runtime decode)
#define OBFUSCATE(str) \
    (snowapril::MetaString< \
        std::make_index_sequence<sizeof(str) - 1>, \
        std::get<snowapril::MetaRandom<__COUNTER__, 30>::value>(snowapril::PrimeNumbers), \
        snowapril::MetaRandom<__COUNTER__, 126>::value \
    >(str).decrypt())
