#pragma once

#include <memory>

#include "hh/analysis/HashList.h"
#include "hh/analysis/IAnalyzer.h"

namespace hh {

// 알려진 악성 SHA-256 대조
class HashListAnalyzer final : public IAnalyzer {
public:
    explicit HashListAnalyzer(std::shared_ptr<const HashList> list) : list_(std::move(list)) {}
    void analyze(const FileContext& context, ScanResult& result) const override;

private:
    std::shared_ptr<const HashList> list_;
};

// 이중 확장자, 확장자와 실제 형식의 불일치
class DisguiseAnalyzer final : public IAnalyzer {
public:
    void analyze(const FileContext& context, ScanResult& result) const override;
};

// 내부를 아직 풀지 못하는 압축 형식(7z, RAR 등)을 "검사 불가"로 표시
class ArchiveAnalyzer final : public IAnalyzer {
public:
    void analyze(const FileContext& context, ScanResult& result) const override;
};

}  // namespace hh
