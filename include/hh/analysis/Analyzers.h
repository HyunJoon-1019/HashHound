#pragma once

#include <memory>

#include "hh/analysis/HashList.h"
#include "hh/analysis/IAnalyzer.h"
#include "hh/analysis/RuleSet.h"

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

// YARA 규칙에 걸리면 "의심". 규칙 이름을 근거로 남긴다.
class YaraAnalyzer final : public IAnalyzer {
public:
    explicit YaraAnalyzer(std::shared_ptr<const RuleSet> rules) : rules_(std::move(rules)) {}
    void analyze(const FileContext& context, ScanResult& result) const override;

private:
    std::shared_ptr<const RuleSet> rules_;
};

// 디스크에 있는 Windows 실행 파일의 코드 서명. 서명 뒤 변조만 "의심"이고 나머지는 근거로만 남긴다.
// 압축 안의 항목은 디스크에 풀지 않으므로 확인하지 않는다.
class SignatureAnalyzer final : public IAnalyzer {
public:
    void analyze(const FileContext& context, ScanResult& result) const override;
};

// 내부를 아직 풀지 못하는 압축 형식(GZIP, CAB)을 "검사 불가"로 표시
class ArchiveAnalyzer final : public IAnalyzer {
public:
    void analyze(const FileContext& context, ScanResult& result) const override;
};

}  // namespace hh
