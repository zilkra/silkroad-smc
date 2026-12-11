#include "logging.h"

#include "silkroad/net/net_log.h"

#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <mutex>

namespace dsf {

namespace {

std::mutex g_log_mutex;
FILE *g_report_log = nullptr;
std::function<void(LogCategory, const std::string &)> g_log_observer;
std::atomic<bool> g_connection_log_enabled(false);

// Local wall clock, to millisecond resolution, as `[HH:MM:SS.mmm] `.
//
// This exists to make a CLIENT CRASH diagnosable. sro_client writes its minidump as
// `0V[2026-08-01 16-03-46]_..._<char>.dmp` -- a wall-clock second -- and every dump faults at the same
// EIP, so the filename's timestamp is the only usable field in it. Without a matching stamp on our side
// there is no way to say WHICH frame we emitted immediately before the client died, and three separate
// theories about the 2026-08-01 crash were argued without that one alignment.
//
// Deliberately NOT folded into FormatLog/FormatLogLine: those are a formatting contract used to build
// strings, and a timestamp belongs to the act of emitting one.
std::string LogTimestamp() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t seconds = std::chrono::system_clock::to_time_t(now);
    const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()) % 1000;
    std::tm parts{};
#ifdef _WIN32
    if (localtime_s(&parts, &seconds) != 0) return std::string();
#else
    if (localtime_r(&seconds, &parts) == nullptr) return std::string();
#endif
    char stamp[24] = {};
#ifdef _WIN32
    const int written = _snprintf_s(stamp, sizeof(stamp), _TRUNCATE, "[%02d:%02d:%02d.%03d] ",
                                    parts.tm_hour, parts.tm_min, parts.tm_sec,
                                    static_cast<int>(milliseconds.count()));
#else
    const int written = std::snprintf(stamp, sizeof(stamp), "[%02d:%02d:%02d.%03d] ",
                                      parts.tm_hour, parts.tm_min, parts.tm_sec,
                                      static_cast<int>(milliseconds.count()));
#endif
    if (written < 0) return std::string();
    return std::string(stamp);
}

// Severity tag for the emitted line. Like the timestamp above, this is a property of EMITTING a line,
// not of building one -- which is why neither belongs in FormatLog/FormatLogLine, whose return value is
// a formatting contract other code embeds and whose shape tests pin.
//
// A4, fixed 2026-08-30: before this the emitted line carried NEITHER. FormatLogLine discarded the
// category ("(void)category;") and LogTimestamp() was defined and called from nowhere in the tree, so
// the two comments asserting the stamp is the only way to correlate a client minidump to a server frame
// were both false in exactly the scenario they were written for. Correlating a clone log line against a
// wire event 17 ms away -- the GameServer S1 root cause -- had to be done from pcap frame times and
// inference instead, and a log with no time of its own was nearly read as evidence for a different run.
const char *LogSeverityTag(LogCategory category) {
    switch (category) {
        case LogCategory::Info:       return "INFO ";
        case LogCategory::Warn:       return "WARN ";
        case LogCategory::Error:      return "ERROR";
        case LogCategory::Connection: break;
    }
    return "CONN ";
}


std::string FormatLogV(LogCategory category,
                       const char *format,
                       va_list arguments) {
    char buffer[0x2000] = {};
#ifdef _WIN32
    const int result = _vsnprintf_s(
        buffer, sizeof(buffer), _TRUNCATE, format, arguments);
#else
    const int result = std::vsnprintf(buffer, sizeof(buffer), format, arguments);
#endif
    if (result < 0) {
        buffer[sizeof(buffer) - 1] = '\0';
    }
    return FormatLogLine(category, buffer);
}

} // namespace

std::string FormatLog(LogCategory category, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    const std::string line = FormatLogV(category, format, arguments);
    va_end(arguments);
    return line;
}

std::string FormatLogLine(LogCategory category,
                          const std::string &message) {
    (void)category;
    return message;
}

void Log(LogCategory category, const char *format, ...) {
    if (!IsLogCategoryEnabled(category)) {
        return;
    }

    va_list arguments;
    va_start(arguments, format);
    const std::string line = FormatLogV(category, format, arguments);
    va_end(arguments);

    // Stamp and tag HERE, at the act of emitting -- not in FormatLog*, whose return value is a
    // formatting contract callers embed elsewhere. Emitting is also the only place the category is
    // still in hand: FormatLogLine deliberately drops it.
    const std::string stamped = LogTimestamp() + "[" + LogSeverityTag(category) + "] " + line;

    std::lock_guard<std::mutex> lock(g_log_mutex);
    // w36-fix N6: the observer runs UNDER g_log_mutex -- an observer that logs (or takes a lock a logging thread holds) deadlocks. Test seam only:
    // record the line and return.
    if (g_log_observer) g_log_observer(category, line);
    std::printf("%s\n", stamped.c_str());
    std::fflush(stdout);
    if (g_report_log != nullptr) {
        std::fprintf(g_report_log, "%s\n", stamped.c_str());
        std::fflush(g_report_log);
    }
}

void SetLogObserverForTest(std::function<void(LogCategory, const std::string &)> observer) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    g_log_observer = std::move(observer);
}

void SetConnectionLogEnabled(bool enabled) {
    g_connection_log_enabled.store(enabled);
}

bool IsLogCategoryEnabled(LogCategory category) {
    return category != LogCategory::Connection ||
           g_connection_log_enabled.load();
}

void OpenReportLog(const std::string &path) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_report_log != nullptr) {
        std::fclose(g_report_log);
        g_report_log = nullptr;
    }
    if (!path.empty()) {
#ifdef _WIN32
        fopen_s(&g_report_log, path.c_str(), "a");
#else
        g_report_log = std::fopen(path.c_str(), "a");
#endif
    }
}

void CloseReportLog() {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_report_log != nullptr) {
        std::fclose(g_report_log);
        g_report_log = nullptr;
    }
}

void LogLine(const std::string &message) {
    Log(LogCategory::Info, "%s", message.c_str());
}

void LogEngineVersionBanner() {
    LogLine("============== Engine Version ================");
}

namespace {

// Route the network core's NetLog() messages (src/net/net_log.h) into Log(), so every
// program that links this file keeps the lines the connector used to write itself.
void ForwardNetLog(silkroad::net::NetLogLevel level, const char *message) {
    LogCategory category = LogCategory::Info;
    switch (level) {
        case silkroad::net::NetLogLevel::Warn:  category = LogCategory::Warn;  break;
        case silkroad::net::NetLogLevel::Error: category = LogCategory::Error; break;
        case silkroad::net::NetLogLevel::Debug:
        case silkroad::net::NetLogLevel::Info:  break;
    }
    Log(category, "%s", message);
}

struct NetLogBridge {
    NetLogBridge() { silkroad::net::SetNetLogSink(&ForwardNetLog); }
};

const NetLogBridge g_net_log_bridge;

} // namespace

}

