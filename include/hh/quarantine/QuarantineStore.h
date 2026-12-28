#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace hh {

struct QuarantineItem {
    std::string id;
    std::filesystem::path originalPath;
    std::string sha256;
    std::string time;
    std::string reason;
};

struct OperationResult {
    bool ok = true;
    std::string error;
};

// 격리 파일은 실행되지 않도록 바이트를 변형해 보관한다. 암호화가 아니다.
// 모든 동작은 호출자가 사용자 확인을 받은 뒤에 호출한다.
class QuarantineStore {
public:
    explicit QuarantineStore(std::filesystem::path directory) : directory_(std::move(directory)) {}

    // 검사 때의 해시와 내용이 다르면 거부한다. 사본 검증 후에만 원본을 지운다.
    OperationResult quarantine(const std::filesystem::path& file, const std::string& sha256, const std::string& time,
                               const std::string& reason);
    // 원래 위치에 파일이 있으면 덮어쓰지 않는다.
    OperationResult restore(const std::string& id);
    OperationResult purge(const std::string& id);
    std::vector<QuarantineItem> list() const;

private:
    bool find(const std::string& id, QuarantineItem& out) const;

    std::filesystem::path directory_;
};

}  // namespace hh
