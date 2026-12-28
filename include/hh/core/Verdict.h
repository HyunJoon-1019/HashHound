#pragma once

namespace hh {

// 값이 클수록 우선한다. "안전" 판정은 의도적으로 두지 않는다.
enum class Verdict { NotFound = 0, Unscannable, Suspicious, KnownMalicious };

constexpr Verdict worst(Verdict a, Verdict b) noexcept { return a < b ? b : a; }

const char* displayName(Verdict verdict) noexcept;

}  // namespace hh
