#pragma once

#include <algorithm>
#include <filesystem>
#include <string>

namespace hh {

// ASCII 범위만 소문자로 바꾼다. 확장자/해시 비교 전용.
inline std::string toLowerAscii(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) {
        return static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
    });
    return text;
}

// ZIP 항목 이름은 UTF-8이 아닐 수 있다(CP949 등). 잘못된 바이트는 '?'로 바꾼다.
inline std::string toValidUtf8(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size();) {
        const auto lead = static_cast<unsigned char>(text[i]);
        const std::size_t length = lead < 0x80 ? 1 : lead >= 0xC2 && lead <= 0xDF ? 2
                                   : lead >= 0xE0 && lead <= 0xEF ? 3 : lead >= 0xF0 && lead <= 0xF4 ? 4 : 0;
        bool valid = length != 0 && i + length <= text.size();
        for (std::size_t k = 1; valid && k < length; ++k) {
            valid = (static_cast<unsigned char>(text[i + k]) & 0xC0) == 0x80;
        }
        if (valid && length >= 3) {  // overlong, surrogate, 범위 초과
            const auto next = static_cast<unsigned char>(text[i + 1]);
            valid = !(lead == 0xE0 && next < 0xA0) && !(lead == 0xED && next > 0x9F) &&
                    !(lead == 0xF0 && next < 0x90) && !(lead == 0xF4 && next > 0x8F);
        }
        if (valid) {
            out.append(text, i, length);
            i += length;
        } else {
            out += '?';
            ++i;
        }
    }
    return out;
}

// 표시·보고서용 경로 문자열. NTFS의 짝 없는 서로게이트는 U+FFFD로 바꾸며 예외를 던지지 않는다.
// (path::u8string()은 MSVC에서 그런 이름에 예외를 던진다.)
inline std::string pathToUtf8(const std::filesystem::path& path) {
#ifdef _WIN32
    const std::wstring& wide = path.native();
    std::string out;
    out.reserve(wide.size());
    for (std::size_t i = 0; i < wide.size(); ++i) {
        char32_t code = static_cast<char16_t>(wide[i]);
        if (code >= 0xD800 && code <= 0xDFFF) {
            const char32_t low = i + 1 < wide.size() ? static_cast<char16_t>(wide[i + 1]) : 0;
            if (code <= 0xDBFF && low >= 0xDC00 && low <= 0xDFFF) {
                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                ++i;
            } else {
                code = 0xFFFD;
            }
        }
        if (code < 0x80) {
            out += static_cast<char>(code);
            continue;
        }
        const int extra = code < 0x800 ? 1 : code < 0x10000 ? 2 : 3;
        out += static_cast<char>(((0xF00 >> (extra + 1)) & 0xFF) | (code >> (6 * extra)));
        for (int k = extra - 1; k >= 0; --k) out += static_cast<char>(0x80 | ((code >> (6 * k)) & 0x3F));
    }
    return out;
#else
    return toValidUtf8(path.native());
#endif
}

}  // namespace hh
