#pragma once

#include <string>
#include <vector>

namespace hh {

// 탭으로 구분한 한 줄 레코드. 탭, 줄바꿈, 역슬래시는 이스케이프한다.
std::string joinFields(const std::vector<std::string>& fields);
std::vector<std::string> splitFields(const std::string& line);

}  // namespace hh
