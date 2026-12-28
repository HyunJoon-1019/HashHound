#pragma once

#include <ostream>
#include <string>
#include <vector>

#include "hh/core/ScanResult.h"

namespace hh {

struct ReportInfo {
    std::string generatedAt;
    std::size_t hashEntries = 0;
    bool cancelled = false;
    bool includeNotFound = false;  // "발견 없음" 항목 목록도 싣는다
};

// 형식을 늘리려면 이 인터페이스의 구현을 추가한다. docx/xlsx는 바이너리 스트림에 써야 한다.
class IReportWriter {
public:
    virtual ~IReportWriter() = default;
    virtual void write(std::ostream& out, const ReportInfo& info, const std::vector<ScanResult>& results) const = 0;
};

class MarkdownReportWriter final : public IReportWriter {
public:
    void write(std::ostream& out, const ReportInfo& info, const std::vector<ScanResult>& results) const override;
};

class DocxReportWriter final : public IReportWriter {
public:
    void write(std::ostream& out, const ReportInfo& info, const std::vector<ScanResult>& results) const override;
};

class XlsxReportWriter final : public IReportWriter {
public:
    void write(std::ostream& out, const ReportInfo& info, const std::vector<ScanResult>& results) const override;
};

}  // namespace hh
