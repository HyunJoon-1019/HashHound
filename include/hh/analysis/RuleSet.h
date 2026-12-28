#pragma once

#include <cstddef>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

struct YR_RULES;

namespace hh {

struct RuleSource {
    std::string space;  // YARA 네임스페이스. 판정 근거에 함께 표시한다.
    std::string text;
};

struct RuleMatches {
    std::vector<std::string> names;
    std::string error;  // 비어 있지 않으면 끝까지 검사하지 못했다.
};

// 컴파일한 YARA 규칙. include 지시문은 허용하지 않는다 (규칙이 다른 파일을 읽지 못하게).
class RuleSet {
public:
    // 하나라도 컴파일되지 않으면 nullptr과 오류 설명
    static std::shared_ptr<const RuleSet> compile(const std::vector<RuleSource>& sources, std::string& error);

    ~RuleSet();
    RuleSet(const RuleSet&) = delete;
    RuleSet& operator=(const RuleSet&) = delete;

    std::size_t count() const { return count_; }
    RuleMatches scanMemory(const std::string& data) const;
    RuleMatches scanFile(const std::filesystem::path& file) const;

private:
    RuleSet() = default;
    YR_RULES* rules_ = nullptr;
    std::size_t count_ = 0;
};

}  // namespace hh
