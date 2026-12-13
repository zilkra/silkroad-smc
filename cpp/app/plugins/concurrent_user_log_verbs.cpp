// concurrent_user_log: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in concurrent_user_log.cpp.

#include "silkroad/smc/plugins/concurrent_user_log.h"
#include "plugins/concurrent_user_log_verbs.h"

#include "cli.h"
#include "text_safe.h"

#include <chrono>
#include <cstdio>
#include <ostream>

namespace silkroad::smc::concurrent_user_log {

namespace {

constexpr int kAnswerTimeoutMs = 10000;   // the CLI contract: an answer or ten seconds

bool ParseUnsigned(const std::string &s, unsigned long long max, unsigned long long &out) {
    if (s.empty()) return false;
    unsigned long long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<unsigned long long>(c - '0');
        if (v > max) return false;
    }
    out = v;
    return true;
}

// The console's own format for a time: "%d-%02d-%02d %02d:%02d:%02d" (ConcurrentUserLog.dll FUN_10005ef0).
std::string TimeText(const LogTime &t) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%d-%02d-%02d %02d:%02d:%02d", static_cast<int>(t.year), static_cast<int>(t.month),
                  static_cast<int>(t.day), static_cast<int>(t.hour), static_cast<int>(t.minute), static_cast<int>(t.second));
    return buf;
}

void PrintResult(std::ostream &out, const GetConcurrentUserLogResult &r) {
    out << "shard: " << (r.shard_id == 0 ? std::string("all shards") : std::to_string(r.shard_id)) << "\n";
    out << "rows: " << r.records.size() << "\n";
    for (const LogRecord &row : r.records) {
        out << "  " << TimeText(row.begin) << " - " << TimeText(row.end) << "  shard " << row.shard_id << "  users "
            << row.users << "\n";
    }
}

void PrintJson(std::ostream &out, const GetConcurrentUserLogResult &r) {
    out << "{\"opcode\":\"0xb412\",\"shard_id\":" << r.shard_id << ",\"records\":[";
    for (size_t i = 0; i < r.records.size(); ++i) {
        const LogRecord &row = r.records[i];
        if (i) out << ",";
        out << "{\"begin\":\"" << TimeText(row.begin) << "\",\"end\":\"" << TimeText(row.end) << "\",\"shard_id\":"
            << row.shard_id << ",\"users\":" << row.users << "}";
    }
    out << "]}\n";
}

} // namespace

// One read verb: build 0x7412, send it, wait for 0xb412, print the rows.
void RegisterConcurrentUserLogVerbs() {
    Verb log;
    log.plugin = "concurrent-user-log";
    log.name = "log";
    log.writes = false;
    log.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        std::vector<std::string> words;
        for (const std::string &a : args) if (a != "--json") words.push_back(a);
        unsigned long long shard = 0;
        unsigned long long period = 0;
        if (words.size() != 4 || !ParseUnsigned(words[0], 0xffff, shard) ||
            !ParseUnsigned(words[1], kPeriodMonth, period) || words[2].size() > 0xffff || words[3].size() > 0xffff) {
            out << "usage: concurrent-user-log log <shard-id:0-65535, 0 = all shards> <period:0-3> "
                   "<begin-time> <end-time>\n"
                << "  the order is shard, then period; period 0 per hour, 1 per day, 2 per week, 3 per month\n"
                << "  begin/end are sent as [u16 len] strings, e.g. \"2026-1-2 03:04:05\"\n";
            return 2;
        }
        const silkroad::net::Packet request = BuildGetConcurrentUserLog(static_cast<uint16_t>(shard),
                                                             static_cast<uint8_t>(period), words[2], words[3]);
        silkroad::net::Packet answer;
        bool got = false;
        HandlerScope scope(link);   // the handler below captures this frame
        scope.Add(kOpLogResult);
        link.On(kOpLogResult, [&](const silkroad::net::Packet &p) {
            if (got) return;
            answer = p;
            got = true;
        });
        if (!link.Send(request)) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, "the session is closed", 1);
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kAnswerTimeoutMs);
        while (!got && std::chrono::steady_clock::now() < deadline) {
            if (!link.Pump(50) && !link.connected()) {
                return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, "the session is closed", 1);
            }
        }
        if (!got) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("no 0xb412 answer within ", (kAnswerTimeoutMs / 1000), " s"), 1);
        }
        GetConcurrentUserLogResult result;
        std::string why;
        if (!ParseGetConcurrentUserLog(answer, result, why)) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("unreadable 0xb412 answer: ", why), 1);
        }
        if (HasFlag(args, "--json")) PrintJson(out, result);
        else PrintResult(out, result);
        return 0;
    };
    RegisterVerb(std::move(log));
}

} // namespace silkroad::smc::concurrent_user_log