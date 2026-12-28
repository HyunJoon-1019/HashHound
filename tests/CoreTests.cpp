#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <stdexcept>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "hh/analysis/JavaRuntimeAnalyzer.h"
#include "hh/core/Text.h"
#include "hh/audit/AuditLog.h"
#include "hh/quarantine/QuarantineStore.h"
#include "hh/detect/FileTypeDetector.h"
#include "hh/hash/Sha256.h"
#include "hh/report/IReportWriter.h"
#include "hh/platform/CodeSignature.h"
#include "hh/scan/ParallelScanner.h"
#include "hh/update/HashListImporter.h"
#include "hh/update/UpdatePackage.h"
#include "monocypher-ed25519.h"
#include "miniz.h"

namespace fs = std::filesystem;

static int failures = 0;
#define CHECK(expr) \
    do { if (!(expr)) { ++failures; std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #expr); } } while (false)

static std::string sha(const std::string& text) {
    hh::Sha256 hash;
    hash.update(text.data(), text.size());
    return hash.finishHex();
}

static fs::path put(const fs::path& file, const std::string& content) {
    std::ofstream(file, std::ios::binary) << content;
    return file;
}

// 메모리에서 ZIP을 만든다.
static std::string zipOf(const std::vector<std::pair<std::string, std::string>>& entries) {
    mz_zip_archive zip{};
    mz_zip_writer_init_heap(&zip, 0, 0);
    for (const auto& [name, data] : entries) {
        mz_zip_writer_add_mem(&zip, name.c_str(), data.data(), data.size(), MZ_BEST_SPEED);
    }
    void* buffer = nullptr;
    size_t size = 0;
    mz_zip_writer_finalize_heap_archive(&zip, &buffer, &size);
    std::string out(static_cast<const char*>(buffer), size);
    mz_zip_writer_end(&zip);
    mz_free(buffer);
    return out;
}

static std::string bytes(const std::string& hex) {
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) out += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    return out;
}

// 7z: docs/report.pdf.exe, plain.txt
static const char* kSevenZip = "377abcaf271c00044022364394000000000000001600000000000000743075dd0100094d5a2066616b656f6e6500e00094007e5d0000813307ae0fcec75c81090a900f5e71b9e029b5641dbca0e5c007520328d57868ca7197fec141b3bcf360a62611e1bb5254308365165b97dd3a12e729ac96ed2c03d45c212d2af98482082a66b25551e8c2924243a6d07ff5fdffc597628d54d2b70f424ac00adf4542d82405e178d1264f9e8dfadfc0b2730d72cb00000017060e0109808600070b010001212101180c80950000";
// 같은 내용을 암호로 잠근 7z
static const char* kLockedSevenZip = "377abcaf271c000432da9ce1ae000000000000001600000000000000136d0e9cb718a9188be8808f3cfd805cbe5d5f37e000a800965d0000813307ae0fcef3724ad4a49b84e054dccb1e6a9eeb81e39b9f80a15ddcdd198c885904c496df6ab00df0184d3caa515bc78f616265d9ba354905ca8fe68607b9f500d381b55b2151775a2ba7171735f565170d5ca1de38ea16ae406fe75468998caa5577e5f384ce920ec0e7c10e10700f701f3feff1f797614f19891d995662c6290fd5252f36872f94fca92ff62734f275000000001706100109809e00070b010001212101180c80a90000";

int main() {
    CHECK(sha("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(sha("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(sha("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    CHECK(sha(std::string(1000000, 'a')) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

    CHECK(hh::detectFileType("MZ\x90") == hh::FileType::PortableExecutable);
    CHECK(hh::detectFileType("plain") == hh::FileType::Unknown);

    const auto affected = [](const char* v) { return hh::matchCve2026_114938(*hh::parseJavaVersion(v)).affected; };
    CHECK(!affected("17.0.5"));
    CHECK(affected("17.0.6"));
    CHECK(affected("17.0.21"));
    CHECK(!affected("17.0.21.1"));
    CHECK(affected("21.0.13"));
    CHECK(!affected("21.0.13.1"));
    CHECK(affected("22.0.2"));
    CHECK(!affected("11.0.25"));
    CHECK(!affected("1.8.0_402"));
    CHECK(!hh::parseJavaVersion("abc"));

    const auto root = fs::temp_directory_path() / "hashhound-tests";
    fs::remove_all(root);
    fs::create_directories(root / "jdk");
    put(root / "known.bin", "abc");
    put(root / "invoice.pdf.exe", "MZ....");
    put(root / "data.zip", std::string("PK\x03\x04", 4));
    put(root / "jdk" / "release", "JAVA_VERSION=\"21.0.2\"\nOS_ARCH=\"x86_64\"\n");

    auto list = std::make_shared<hh::HashList>();
    std::istringstream lines("# comment\nnot-a-hash x\n" + sha("abc") + " Test.Sample\n");
    CHECK(list->load(lines) == 1);
    const auto engine = hh::makeDefaultEngine(list);

    CHECK(engine.scanFile(root / "known.bin").verdict == hh::Verdict::KnownMalicious);
    CHECK(engine.scanFile(root / "invoice.pdf.exe").verdict == hh::Verdict::Suspicious);
    CHECK(engine.scanFile(root / "data.zip").verdict == hh::Verdict::Unscannable);
    CHECK(engine.scanFile(root / "jdk" / "release").cves.size() == 1);
    CHECK(engine.scanFile(root / "missing").verdict == hh::Verdict::Unscannable);

    std::vector<hh::ScanResult> results;
    std::atomic_bool cancel{false};
    hh::ParallelScanner(engine, 1).scan({root}, [&](hh::ScanResult&& r) { results.push_back(std::move(r)); }, cancel);
    CHECK(results.size() == 4);

    const auto clean = put(root / "clean.zip", zipOf({{"a.txt", "hello"}}));
    CHECK(engine.scanFile(clean).verdict == hh::Verdict::NotFound);

    const auto nested = put(root / "nested.zip", zipOf({{"inner.zip", zipOf({{"x.bin", "abc"}})},
                                                       {"\xC7\xD1.pdf.exe", "MZ"}}));
    std::vector<hh::ScanResult> children;
    const auto parent = engine.scanFile(nested, [&](hh::ScanResult&& r) { children.push_back(std::move(r)); });
    CHECK(parent.verdict == hh::Verdict::KnownMalicious);
    CHECK(children.size() == 2);
    CHECK(children.size() == 2 && children[0].verdict == hh::Verdict::KnownMalicious);
    CHECK(hh::toValidUtf8("\xC7\xD1") == "??");
    CHECK(hh::toValidUtf8("한글") == "한글");

    hh::QuarantineStore store(root / "vault");
    const auto victim = put(root / "victim.bin", "abc");
    CHECK(!store.quarantine(victim, sha("changed"), "t", "r").ok);
    CHECK(fs::exists(victim));
    CHECK(store.quarantine(victim, sha("abc"), "t", "r\twith tab").ok);
    CHECK(!fs::exists(victim));
    CHECK(store.list().size() == 1);
    put(victim, "someone else");
    CHECK(!store.restore(store.list().front().id).ok);
    fs::remove(victim);
    CHECK(store.restore(store.list().front().id).ok);
    CHECK(store.list().empty());
    CHECK(engine.scanFile(victim).sha256 == sha("abc"));

    const auto logFile = root / "audit.log";
    hh::AuditLog log(logFile);
    CHECK(log.append({"t1", "scan", "a\tb", "d\nd"}));
    CHECK(log.append({"t2", "restore", "x", ""}));
    CHECK(log.append({"t3", "purge", "y", ""}));
    CHECK(log.entries().size() == 3 && log.entries()[0].target == "a\tb");
    CHECK(log.verify().intact);
    std::string text;
    {
        std::ifstream in(logFile, std::ios::binary);
        text.assign(std::istreambuf_iterator<char>(in), {});
    }
    text.replace(text.find("restore"), 7, "removed");
    put(logFile, text);
    CHECK(!log.verify().intact && log.verify().brokenLine == 2);

    std::ostringstream report;
    hh::MarkdownReportWriter{}.write(report, {"now", list->size(), false}, results);
    CHECK(report.str().find("CVE-2026-114938") != std::string::npos);

    // docx/xlsx: 유효한 ZIP이어야 하고, 파일 이름은 XML로 해석되지 않아야 한다.
    {
        std::vector<hh::ScanResult> sample(1);
        sample[0].path = fs::u8path("=cmd<a>&\x01.exe");
        sample[0].flag(hh::Verdict::Suspicious, "test", "d\"q\"");
        const hh::DocxReportWriter docx;
        const hh::XlsxReportWriter xlsx;
        const std::pair<const hh::IReportWriter*, const char*> writers[] = {{&docx, "word/document.xml"},
                                                                          {&xlsx, "xl/worksheets/sheet2.xml"}};
        for (const auto& [writer, part] : writers) {
            std::ostringstream out(std::ios::binary);
            writer->write(out, {"now", 1, false}, sample);
            const auto bytes = out.str();
            mz_zip_archive zip{};
            CHECK(mz_zip_reader_init_mem(&zip, bytes.data(), bytes.size(), 0));
            size_t size = 0;
            void* data = mz_zip_reader_extract_file_to_heap(&zip, part, &size, 0);
            CHECK(data != nullptr);
            const std::string content(static_cast<const char*>(data ? data : ""), size);
            CHECK(content.find("=cmd&lt;a&gt;&amp;?.exe") != std::string::npos);
            CHECK(content.find("<f>") == std::string::npos);
            mz_free(data);
            mz_zip_reader_end(&zip);
        }
    }

    // 검사 범위 옵션: 건너뛴 것은 "검사 불가"로 남아야 한다.
    const auto zipped = put(root / "opt.zip", zipOf({{"a.txt", "sample"}}));
    auto limited = hh::makeDefaultEngine(list);
    hh::ScanOptions options;
    options.inspectArchives = false;
    limited.setOptions(options);
    CHECK(limited.scanFile(zipped).verdict == hh::Verdict::Unscannable);
    options = {};
    options.maxFileBytes = 2;
    limited.setOptions(options);
    CHECK(limited.scanFile(victim).verdict == hh::Verdict::Unscannable);

    // 해시 목록 가져오기
    const auto source = put(root / "new.txt", "# c\n" + sha("one") + " One\nbroken line\n" + sha("two") + " Two\r\n");
    const auto userList = root / "user.txt";
    hh::HashList current;
    const auto preview = hh::previewImport(source, current);
    CHECK(preview.error.empty() && preview.valid == 2 && preview.added == 2 && preview.skipped == 1);
    std::string importError;
    CHECK(hh::importHashList(source, userList, importError));
    CHECK(hh::importHashList(put(root / "more.txt", sha("three") + " Three\n"), userList, importError));
    hh::HashList merged;
    CHECK(merged.loadFile(userList) == 3);
    CHECK(fs::exists(root / "user.txt.bak"));
    CHECK(!hh::importHashList(put(root / "bad.txt", "nothing here\n"), userList, importError));
    hh::HashList untouched;
    CHECK(untouched.loadFile(userList) == 3);

    // 서명된 업데이트
    {
        std::uint8_t seed[32] = {1, 2, 3};
        std::uint8_t secret[64];
        hh::PublicKey key{};
        crypto_ed25519_key_pair(secret, key.data(), seed);
        const auto signText = [&](const std::string& text) {
            std::string signature(64, '\0');
            crypto_ed25519_sign(reinterpret_cast<std::uint8_t*>(signature.data()), secret,
                                reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
            return signature;
        };
        const std::string data = sha("one") + " One\n";
        const auto manifestFor = [&](const std::string& version, const std::string& name) {
            return "hashhound-update 1\nversion " + version + "\nfile " + name + ' ' + std::to_string(data.size()) +
                   ' ' + sha(data) + '\n';
        };
        const auto folder = root / "signed";
        const auto manifest = manifestFor("2", "known_bad_sha256.txt");
        const std::map<std::string, std::string> contents{{"known_bad_sha256.txt", data}};
        std::string error;
        CHECK(!hh::loadInstalledUpdate(folder, key, error) && error.empty());
        CHECK(hh::installUpdate(manifest, signText(manifest), contents, folder, key, error));
        CHECK(hh::loadInstalledUpdate(folder, key, error).has_value());
        CHECK(!hh::installUpdate(manifest, signText(manifest), contents, folder, key, error));  // 같은 버전

        const auto newer = manifestFor("3", "known_bad_sha256.txt");
        auto badSignature = signText(newer);
        badSignature[0] = static_cast<char>(badSignature[0] ^ 1);
        CHECK(!hh::installUpdate(newer, badSignature, contents, folder, key, error));
        CHECK(!hh::installUpdate(newer, signText(newer), {{"known_bad_sha256.txt", data + "x"}}, folder, key, error));
        const auto traversal = manifestFor("4", "../evil.txt");
        CHECK(!hh::installUpdate(traversal, signText(traversal), {{"../evil.txt", data}}, folder, key, error));
        hh::PublicKey other = key;
        other[0] ^= 1;
        CHECK(!hh::loadInstalledUpdate(folder, other, error) && !error.empty());

        CHECK(hh::installUpdate(newer, signText(newer), contents, folder, key, error));
        CHECK(fs::exists(root / "signed.bak"));
        put(folder / "known_bad_sha256.txt", "changed\n");
        CHECK(!hh::loadInstalledUpdate(folder, key, error) && !error.empty());
        // 데이터 파일이 손상되어도 설치된 버전보다 낮은 것으로 되돌릴 수 없다.
        const auto older = manifestFor("1", "known_bad_sha256.txt");
        CHECK(!hh::installUpdate(older, signText(older), contents, folder, key, error));
        CHECK(hh::parsePublicKey("# c\n" + std::string(64, 'a') + "\r\n").has_value());
        CHECK(!hh::parsePublicKey("abc").has_value());
    }

    // 7z 내부 검사
    {
        const auto seven = bytes(kSevenZip);
        std::vector<hh::ScanResult> found;
        const auto sink = [&](hh::ScanResult&& child) { found.push_back(std::move(child)); };
        const auto plain = engine.scanFile(put(root / "a.7z", seven), sink);
        CHECK(plain.type == hh::FileType::SevenZip && plain.verdict == hh::Verdict::Suspicious);
        CHECK(found.size() == 1 && found[0].path.u8string().find("report.pdf.exe") != std::string::npos);

        found.clear();
        const auto nested = engine.scanFile(put(root / "n.zip", zipOf({{"inner.7z", seven}})), sink);
        CHECK(nested.verdict == hh::Verdict::Suspicious && !found.empty());

        const auto locked = engine.scanFile(put(root / "locked.7z", bytes(kLockedSevenZip)));
        CHECK(locked.verdict == hh::Verdict::Unscannable);
        const auto cut = engine.scanFile(put(root / "cut.7z", seven.substr(0, seven.size() / 2)));
        CHECK(cut.verdict == hh::Verdict::Unscannable);
    }

    // YARA 규칙
    {
        std::string error;
        const auto rules = hh::RuleSet::compile(
            {{"test", "rule Marker { strings: $a = \"HH-TEST-MARKER\" condition: $a }"}}, error);
        CHECK(rules && rules->count() == 1 && error.empty());
        CHECK(!hh::RuleSet::compile({{"test", "rule Broken {"}}, error) && !error.empty());
        CHECK(!hh::RuleSet::compile({{"test", "include \"other.yar\""}}, error));
        const auto withRules = hh::makeDefaultEngine(list, rules);
        const auto hit = withRules.scanFile(put(root / "marked.txt", "xx HH-TEST-MARKER xx"));
        CHECK(hit.verdict == hh::Verdict::Suspicious);
        CHECK(withRules.scanFile(put(root / "clean.txt", "nothing")).verdict == hh::Verdict::NotFound);
        std::vector<hh::ScanResult> inside;
        const auto zipped = withRules.scanFile(put(root / "m.zip", zipOf({{"a.txt", "HH-TEST-MARKER"}})),
                                               [&](hh::ScanResult&& child) { inside.push_back(std::move(child)); });
        CHECK(zipped.verdict == hh::Verdict::Suspicious && inside.size() == 1);
    }

    // 병렬 검사: 스레드 수와 관계없이 같은 결과가 나와야 한다.
    {
        const auto many = root / "many";
        fs::create_directories(many);
        for (int i = 0; i < 200; ++i) put(many / ("f" + std::to_string(i)), i % 10 == 0 ? "abc" : std::to_string(i));
        put(many / "pack.zip", zipOf({{"x.bin", "abc"}, {"y.txt", "y"}}));
        const auto collect = [&](unsigned threads) {
            std::vector<std::string> lines;
            const std::atomic_bool keep{false};
            hh::ParallelScanner(engine, threads).scan(
                {many},
                [&](hh::ScanResult&& r) {
                    lines.push_back(r.path.u8string() + '|' + std::to_string(static_cast<int>(r.verdict)));
                },
                keep);
            std::sort(lines.begin(), lines.end());
            return lines;
        };
        const auto single = collect(1);
        CHECK(single.size() == 202 && collect(4) == single);
        CHECK(hh::ParallelScanner(engine, 99).threads() == hh::ParallelScanner::kMaxThreads);

        std::atomic_bool stop{false};
        std::size_t seen = 0;
        hh::ParallelScanner(engine, 4).scan({many}, [&](hh::ScanResult&&) { ++seen, stop = true; }, stop);
        CHECK(seen >= 1 && seen < 202);

        // 작업 스레드의 예외는 호출자에게 전달되어야 한다.
        bool thrown = false;
        const std::atomic_bool keep{false};
        try {
            hh::ParallelScanner(engine, 4).scan(
                {many}, [](hh::ScanResult&&) { throw std::runtime_error("sink"); }, keep);
        } catch (const std::runtime_error&) {
            thrown = true;
        }
        CHECK(thrown);
    }

    // 리뷰에서 찾은 문제들의 회귀 시험
    {
        // 디렉터리 속성을 붙인 항목도 내용을 검사해야 한다.
        auto disguised = zipOf({{"evil.bin", "abc"}});
        const auto central = disguised.find("PK\x01\x02");
        CHECK(central != std::string::npos);
        disguised[central + 38] = 0x10;
        std::vector<hh::ScanResult> inside;
        const auto outer = engine.scanFile(put(root / "dirattr.zip", disguised),
                                           [&](hh::ScanResult&& r) { inside.push_back(std::move(r)); });
        CHECK(outer.verdict == hh::Verdict::KnownMalicious && inside.size() == 1);

        hh::HashList withBom;
        std::istringstream bom("\xEF\xBB\xBF" + sha("abc") + " Bom\n");
        CHECK(withBom.load(bom) == 1);

        const auto unreadable = root / "audit-dir";
        fs::create_directories(unreadable);
        hh::AuditLog broken(unreadable);
        CHECK(!broken.verify().readable && !broken.verify().intact);
        CHECK(!broken.append({"t", "a", "b", "c"}));

        hh::QuarantineStore vault(root / "vault2");
        const auto item = put(root / "item.bin", "abc");
        CHECK(vault.quarantine(item, sha("abc"), "t", "r").ok);
        put(item, "newer");
        CHECK(!vault.restore(vault.list().front().id).ok);
        std::ifstream in(item, std::ios::binary);
        CHECK(std::string(std::istreambuf_iterator<char>(in), {}) == "newer");

#ifndef _WIN32
        const auto linked = root / "linked";
        fs::create_directories(linked);
        fs::create_symlink(item, linked / "link");
        std::vector<hh::ScanResult> skipped;
        const std::atomic_bool keep{false};
        hh::ParallelScanner(engine, 2).scan({linked}, [&](hh::ScanResult&& r) { skipped.push_back(std::move(r)); }, keep);
        CHECK(skipped.size() == 1 && skipped[0].verdict == hh::Verdict::Unscannable);
        CHECK(hh::checkSignature(item) == hh::SignatureState::Unsupported);
#else
        // 서명이 없는 실행 파일(시험 프로그램 자신)
        wchar_t self[MAX_PATH]{};
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        CHECK(hh::checkSignature(self) == hh::SignatureState::Absent);
        // 포함 서명이 있는 시스템 파일을 고치면 변조로 판정해야 한다.
        const fs::path runtime = L"C:\\Windows\\System32\\vcruntime140.dll";
        if (fs::exists(runtime) && hh::checkSignature(runtime) == hh::SignatureState::Valid) {
            const auto copy = root / "tampered.dll";
            fs::copy_file(runtime, copy);
            {
                std::fstream edit(copy, std::ios::in | std::ios::out | std::ios::binary);
                edit.seekg(0x600);
                const char original = static_cast<char>(edit.get());
                edit.seekp(0x600);
                edit.put(static_cast<char>(original ^ 0x5A));
            }
            CHECK(hh::checkSignature(copy) == hh::SignatureState::Tampered);
            CHECK(engine.scanFile(copy).verdict == hh::Verdict::Suspicious);
        }
#endif
    }

    fs::remove_all(root);
    std::printf(failures == 0 ? "All tests passed\n" : "%d test(s) failed\n", failures);
    return failures == 0 ? 0 : 1;
}
