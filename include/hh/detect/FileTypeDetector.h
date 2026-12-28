#pragma once

#include <string_view>

#include "hh/core/FileType.h"

namespace hh {

// 확장자를 믿지 않고 파일 앞부분의 매직 바이트로 판별한다.
FileType detectFileType(std::string_view header) noexcept;

}  // namespace hh
