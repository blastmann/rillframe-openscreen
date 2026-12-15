#include "platform/api/logging.h"

#include <cstdlib>

namespace openscreen {

bool IsLoggingOn(LogLevel level, std::string_view) {
  return level == LogLevel::kFatal;
}

void LogWithLevel(LogLevel, const char*, int, std::stringstream) {
  // The embedding Rust application receives stable error statuses. Do not
  // forward remote-controlled protocol data into a process or system log.
}

[[noreturn]] void Break() {
  std::abort();
}

}  // namespace openscreen
