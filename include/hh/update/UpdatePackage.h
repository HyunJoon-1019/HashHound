#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// 서명된 업데이트 꾸러미
//   manifest.txt  형식 버전, 데이터 버전, 파일 이름·크기·SHA-256
//   manifest.sig  manifest.txt의 Ed25519 서명 (64바이트)
//   데이터 파일들
namespace hh {

inline constexpr const char* kManifestName = "manifest.txt";
inline constexpr const char* kSignatureName = "manifest.sig";
inline constexpr std::size_t kMaxManifestBytes = 64 * 1024;
inline constexpr std::uint64_t kMaxUpdateFileBytes = 64ULL * 1024 * 1024;

using PublicKey = std::array<std::uint8_t, 32>;

struct UpdateFile {
    std::string name;
    std::uint64_t size = 0;
    std::string sha256;
};

struct UpdateManifest {
    std::uint64_t version = 0;
    std::vector<UpdateFile> files;
};

// 64자리 16진수. 앞뒤 공백과 '#' 주석 줄은 무시한다.
std::optional<PublicKey> parsePublicKey(std::string_view text);

// 꾸러미에 넣을 수 있는 파일 이름. 경로가 섞인 이름은 받지 않는다.
bool isAllowedUpdateFile(std::string_view name);

// 서명을 먼저 확인한 뒤에만 내용을 해석한다.
std::optional<UpdateManifest> verifyManifest(const std::string& manifest, const std::string& signature,
                                             const PublicKey& key, std::string& error);

bool matchesManifest(const UpdateFile& file, const std::string& content);

struct InstalledUpdate {
    UpdateManifest manifest;
    std::filesystem::path folder;
};

// 설치된 꾸러미를 읽을 때마다 서명과 파일 해시를 다시 확인한다.
// 설치된 것이 없으면 nullopt이고 error는 비어 있다.
std::optional<InstalledUpdate> loadInstalledUpdate(const std::filesystem::path& folder, const PublicKey& key,
                                                   std::string& error);

// 검증을 모두 통과해야 folder를 교체한다. 이전 꾸러미는 <folder>.bak으로 남긴다.
// 지금 설치된 것보다 버전이 높지 않으면 거절한다.
bool installUpdate(const std::string& manifest, const std::string& signature,
                   const std::map<std::string, std::string>& contents, const std::filesystem::path& folder,
                   const PublicKey& key, std::string& error);

}  // namespace hh
