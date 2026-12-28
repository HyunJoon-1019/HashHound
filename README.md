# HashHound

[![Headers](https://github.com/HyunJoon-1019/HashHound/actions/workflows/headers.yml/badge.svg)](https://github.com/HyunJoon-1019/HashHound/actions/workflows/headers.yml)
[![Docs](https://github.com/HyunJoon-1019/HashHound/actions/workflows/docs.yml/badge.svg)](https://github.com/HyunJoon-1019/HashHound/actions/workflows/docs.yml)

> **포트폴리오 공개 저장소** — 공개 API 헤더, 문서, 검증 테스트만 포함합니다.
> 구현부(`src/`)는 공개하지 않으므로 이 저장소만으로는 빌드되지 않습니다.
> 코드 리뷰나 상세 내용이 필요하시면 이슈로 남겨주세요.

**C++17 + Qt 6 Windows 파일 보안 검사 도구**

파일의 해시·형식·위장 여부·압축 내부·YARA 규칙을 검사하고, 판정 근거와 함께 보고서를 남깁니다. **파일을 자동으로 격리하거나 지우지 않고**, 검사 대상을 실행하지 않습니다.

```
공개 헤더     25개     814줄
구현부       107개   6,749줄      ← 비공개
검증 테스트    1개                ← 검사 101건
```

## 화면

아래는 Linux에서 화면 없이 렌더링한 예시 데이터입니다. 배포 대상은 Windows입니다.

![검사 결과](docs/images/01-scan.png)

| | |
|:--|:--|
| ![밝은 테마](docs/images/02-scan-light.png)<br>**밝은 테마** — 테마 5종, 강조색·글자 크기 선택 | ![기준 데이터](docs/images/03-data.png)<br>**기준 데이터** — 해시 목록, YARA 규칙, 서명된 업데이트 |

![설정](docs/images/04-settings.png)

## 기능

| 분류 | 내용 |
|---|---|
| **검사** | SHA-256 해시 목록 대조 · 확장자 위장 · ZIP·7z·RAR 내부(깊이·개수·크기 상한) · YARA 규칙 · 실행 파일 코드 서명(변조 감지) · 병렬 검사 |
| **취약점** | Java 런타임의 `release` 파일로 CVE-2026-114938 해당 버전 확인 |
| **격리** | 사용자가 확인한 파일만 난독화해 보관, 복원 가능 |
| **감사 로그** | 해시 체인으로 중간 수정·삭제 감지 |
| **보고서** | Word · Excel · Markdown |
| **업데이트** | Ed25519 서명 확인 · 버전 역행 거절 · 적용 전 확인 |
| **화면** | 진행 표시 · 요약 카드 클릭 필터 · 결과 우클릭 메뉴(복사, 폴더 열기, 격리) |

GZIP·CAB 내부 검사는 아직 없어 "검사 불가"로 표시합니다. YARA 기본 규칙은 포함하지 않습니다.

## 설계 원칙

- "안전"이라고 판정하지 않습니다. 결과는 *알려진 악성 · 의심 · 발견 없음 · 검사 불가*이고, CVE는 따로 표시합니다.
- 상한에 걸려 보지 못한 것은 조용히 넘기지 않고 "검사 불가"로 남깁니다.
- 네트워크는 사용자가 업데이트 확인을 눌렀을 때만 씁니다.
- 파일 이름은 신뢰할 수 없는 입력으로 보고 화면과 보고서에서 이스케이프합니다.

공개 API: [`include/hh/`](include/hh/) · 검증 소스: [`tests/`](tests/)

## 문서

| 문서 | 내용 |
|---|---|
| [Design.md](docs/Design.md) | 모듈 구조와 설계 판단 |
| [Verification.md](docs/Verification.md) | 무엇을 확인했고 무엇을 확인하지 않았는지 |

## 빌드 환경

| 항목 | 값 |
|---|---|
| 대상 | Windows x64 |
| 컴파일러 | MSVC 2022 |
| 프레임워크 | Qt 6 (LGPLv3, 동적 링크) |
| 포함 구성 요소 | miniz (MIT) · Monocypher (BSD-2-Clause) · libarchive (BSD-2-Clause) · liblzma (0BSD) · YARA (BSD-3-Clause) · Pretendard (OFL-1.1) |

## 라이선스

[LICENSE](LICENSE) 를 참고하세요 — 열람과 기술 검토는 허용하되, 사용 권한은 부여하지 않습니다.
