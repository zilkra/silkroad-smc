#pragma once

#include <functional>
#include <string>

namespace dsf {

enum class LogCategory {
    Info,
    Warn,
    Error,
    Connection
};

std::string FormatLog(LogCategory category, const char *format, ...);
std::string FormatLogLine(LogCategory category, const std::string &message);
void Log(LogCategory category, const char *format, ...);

// Test seam (w36): sees every EMITTED line (category + message, no timestamp). An empty function clears it. Used by the failure-injection
// pins to record the log class (Info / Warn / Error) a sequence produced; never set in production.
// Test seam. The observer is called UNDER the log mutex: it must only record the line and return (an observer that logs deadlocks).
void SetLogObserverForTest(std::function<void(LogCategory, const std::string &)> observer);

void SetConnectionLogEnabled(bool enabled);
bool IsLogCategoryEnabled(LogCategory category);

void OpenReportLog(const std::string &path);
void CloseReportLog();

inline std::string ExpectedInfoLine(const std::string &message) {
    return message;
}

inline std::string ExpectedErrorLine(const std::string &message) {
    return message;
}

void LogLine(const std::string &message);
void LogEngineVersionBanner();

}

