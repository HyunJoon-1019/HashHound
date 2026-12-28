#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "hh/core/FileType.h"
#include "hh/core/Verdict.h"

namespace hh {

struct Evidence {
    std::string source;  // 어떤 분석기가
    std::string detail;  // 왜 그렇게 판단했는가
};

// 취약점(CVE)은 악성 판정과 별개의 축이다.
struct CveFinding {
    std::string id;
    std::string component;
    std::string detail;
    std::string remedy;
};

struct ScanResult {
    std::filesystem::path path;
    std::uint64_t size = 0;
    std::string sha256;
    FileType type = FileType::Unknown;
    Verdict verdict = Verdict::NotFound;
    std::vector<Evidence> evidence;
    std::vector<CveFinding> cves;

    void flag(Verdict level, std::string source, std::string detail) {
        verdict = worst(verdict, level);
        evidence.push_back({std::move(source), std::move(detail)});
    }
};

}  // namespace hh
