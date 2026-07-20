#pragma once
#include <string>

// Compile-time XOR string obfuscation
// Kullanim: OBF("hello") -> runtime'da decode edilmis std::string
// Binary'de string'ler sifrelenmis halde durur

#define _OBF_KEY 0x4B

template<int N>
struct ObfStr {
    char buf[N];
    constexpr ObfStr(const char (&s)[N]) {
        for (int i = 0; i < N; i++) buf[i] = s[i] ^ _OBF_KEY;
    }
    std::string decode() const {
        std::string out;
        out.reserve(N - 1);
        for (int i = 0; i < N - 1; i++) out += (char)(buf[i] ^ _OBF_KEY);
        return out;
    }
};

#define OBF(s) (ObfStr<sizeof(s)>(s).decode())
