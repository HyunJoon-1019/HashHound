#pragma once

#include <cstddef>
#include <filesystem>
#include <string>

#include "hh/analysis/HashList.h"

namespace hh {

// 사용자가 고른 해시 목록 파일을 검토하고, 사용자 목록에 합친다.
// 서명 검증은 아직 없으므로 가져오기 전에 반드시 사용자 확인을 받아야 한다.
struct ImportPreview {
    std::size_t valid = 0;    // 형식이 맞는 서로 다른 해시
    std::size_t added = 0;    // 지금 목록에 없는 해시
    std::size_t skipped = 0;  // 주석·빈 줄이 아닌데 형식이 틀린 줄
    std::string error;        // 비어 있지 않으면 가져올 수 없다
};

ImportPreview previewImport(const std::filesystem::path& source, const HashList& current);

// userList에 합친다. 임시 파일에 쓴 뒤 교체하며, 이전 파일은 .bak으로 남긴다.
bool importHashList(const std::filesystem::path& source, const std::filesystem::path& userList, std::string& error);

}  // namespace hh
