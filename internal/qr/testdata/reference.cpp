// Generates golden.txt from Project Nayuki's C++ QR Code generator, the
// library internal/qr is ported from. Put its qrcodegen.hpp and
// qrcodegen.cpp (https://github.com/nayuki/QR-Code-generator, cpp/) next
// to this file, then:
//
//   g++ -std=c++17 -O2 -o reference reference.cpp qrcodegen.cpp
//   ./reference | python3 -I summarize.py > golden.txt
//
// For each case it prints the input, the version, error correction level
// and mask chosen, and the module grid, one row per line ('#' dark).
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>
#include "qrcodegen.hpp"

using qrcodegen::QrCode;

// The same generator as inputFor in qr_test.go.
static std::vector<uint8_t> input(uint32_t seed, int n) {
    std::vector<uint8_t> v;
    uint32_t x = seed * 2654435761u + 1;
    for (int i = 0; i < n; i++) {
        x = x * 1664525u + 1013904223u;
        v.push_back(static_cast<uint8_t>(x >> 24));
    }
    return v;
}

static void emit(const char *name, const std::vector<uint8_t> &data, QrCode::Ecc ecl) {
    QrCode qr = QrCode::encodeBinary(data, ecl);
    std::printf("case %s %d %d %d %d\n", name, static_cast<int>(data.size()),
                qr.getVersion(), static_cast<int>(qr.getErrorCorrectionLevel()), qr.getMask());
    for (int y = 0; y < qr.getSize(); y++) {
        for (int x = 0; x < qr.getSize(); x++)
            std::putchar(qr.getModule(x, y) ? '#' : '.');
        std::putchar('\n');
    }
}

int main() {
    const int lengths[] = {0, 1, 2, 7, 14, 15, 16, 26, 27, 42, 62, 84, 106, 122, 152,
                           180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666,
                           711, 779, 857, 911, 997, 1059, 1125, 1190, 1264, 1370, 1452,
                           1538, 1628, 1722, 1809, 1911, 1989, 2099, 2213, 2331};
    uint32_t seed = 1;
    for (int n : lengths) {
        char name[32];
        std::snprintf(name, sizeof name, "random-%u", seed);
        emit(name, input(seed++, n), QrCode::Ecc::MEDIUM);
    }
    for (QrCode::Ecc e : {QrCode::Ecc::LOW, QrCode::Ecc::QUARTILE, QrCode::Ecc::HIGH}) {
        char name[32];
        std::snprintf(name, sizeof name, "ecc-%d", static_cast<int>(e));
        emit(name, input(seed++, 100), e);
    }
    std::string uri = "otpauth://totp/Example%20Corp:ana@example.org?algorithm=SHA1&digits=6"
                      "&issuer=Example+Corp&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    emit("otpauth", std::vector<uint8_t>(uri.begin(), uri.end()), QrCode::Ecc::MEDIUM);
    return 0;
}
