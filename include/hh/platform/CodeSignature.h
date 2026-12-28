#pragma once

#include <filesystem>

namespace hh {

// 파일에 포함된 Authenticode 서명의 상태
enum class SignatureState {
    Unsupported,  // 이 운영체제에서는 확인하지 않는다.
    Absent,       // 포함된 서명이 없다. 카탈로그 서명은 확인하지 않는다.
    Valid,
    Tampered,     // 서명 뒤에 파일 내용이 바뀌었다.
    Untrusted,    // 서명은 있으나 신뢰할 수 없다 (만료, 알 수 없는 발급자 등).
    Unknown,      // 확인에 실패했다.
};

// 네트워크를 쓰지 않는다(폐지 여부는 확인하지 않음). 대상 파일을 실행하지 않는다.
SignatureState checkSignature(const std::filesystem::path& file);

}  // namespace hh
