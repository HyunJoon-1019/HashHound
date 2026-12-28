#pragma once

#include <filesystem>
#include <functional>
#include <string>

namespace hh {

struct WalkCallbacks {
    std::function<bool(const std::filesystem::path&)> onFile;  // false면 중단
    std::function<void(const std::filesystem::path&, const std::string&)> onError;
};

// 파일이면 그대로, 폴더면 하위 파일을 순회한다. 심볼릭 링크는 따라가지 않는다.
bool walkFiles(const std::filesystem::path& root, const WalkCallbacks& callbacks);

}  // namespace hh
