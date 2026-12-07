// Replaces src/pystack/_pystack/logging.cpp for the harnesses: the real one
// forwards to Python's `logging` module through nanobind, which needs an embedded interpreter.
// Logging is off, so every LOG(...) in the library is a no-op and no state is kept across inputs.
#include "logging.h"
namespace pystack {
bool isLoggingEnabled(logLevel) { return false; }
void logWithPython(const std::string&, int) {}
void initializePythonLoggerInterface() {}
}  // namespace pystack
