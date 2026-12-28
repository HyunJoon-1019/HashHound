#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace hh {

struct AuditEntry {
    std::string time;
    std::string action;
    std::string target;
    std::string detail;
};

struct AuditCheck {
    bool intact = true;
    std::size_t brokenLine = 0;  // 1부터. intact면 0
    bool readable = true;        // 로그를 읽지 못했으면 false (intact도 false)
};

// 덧붙이기 전용 로그. 각 줄의 해시가 앞줄의 해시를 포함해서 중간 수정·삭제가 드러난다.
// 한계: 마지막 줄들을 잘라 내거나 파일 전체를 다시 만드는 것은 이 방식으로 알 수 없다.
class AuditLog {
public:
    explicit AuditLog(std::filesystem::path file) : file_(std::move(file)) {}

    bool append(const AuditEntry& entry);
    std::vector<AuditEntry> entries() const;
    AuditCheck verify() const;

private:
    std::filesystem::path file_;
};

}  // namespace hh
