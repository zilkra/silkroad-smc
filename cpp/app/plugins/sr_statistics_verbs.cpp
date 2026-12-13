// sr_statistics: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_statistics.cpp.

#include "silkroad/smc/plugins/sr_statistics.h"
#include "plugins/sr_statistics_verbs.h"

#include "cli.h"
#include "silkroad/smc/link.h"
#include "text_safe.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc {

namespace sr_statistics {

namespace {

constexpr int kAnswerTimeoutMs = 10000;

}  // namespace

namespace {

struct AnswerState {
    bool got = false;
    silkroad::net::Packet pkt;
};

std::shared_ptr<AnswerState> WaitFor(Link &link, const std::vector<uint16_t> &ops, int timeout_ms) {
    auto state = std::make_shared<AnswerState>();
    HandlerScope scope(link);   // Off for every opcode once the wait is over
    for (uint16_t op : ops) {
        scope.Add(op);
        link.On(op, [state](const silkroad::net::Packet &p) {
            if (!state->got) {
                state->got = true;
                state->pkt = p;
            }
        });
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!state->got && link.connected() && std::chrono::steady_clock::now() < deadline) {
        link.Pump(20);
    }
    return state;
}

std::vector<std::string> Positional(const std::vector<std::string> &args) {
    std::vector<std::string> out;
    for (const std::string &a : args) {
        if (a != "--json") out.push_back(a);
    }
    return out;
}

std::string Hex(const std::vector<uint8_t> &b) {
    static const char *digits = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < b.size(); ++i) {
        if (i) s.push_back(' ');
        s.push_back(digits[b[i] >> 4]);
        s.push_back(digits[b[i] & 0xf]);
    }
    return s;
}

std::string OpcodeText(uint16_t op) {
    static const char *digits = "0123456789abcdef";
    std::string s = "0x";
    for (int shift = 12; shift >= 0; shift -= 4) s.push_back(digits[(op >> shift) & 0xf]);
    return s;
}

bool PickU64(const std::vector<std::string> &args, size_t i, uint64_t max, const char *usage, uint64_t &out,
             std::ostream &os) {
    if (i >= args.size() || args[i].empty()) {
        os << "usage: " << usage << "\n";
        return false;
    }
    uint64_t v = 0;
    for (char c : args[i]) {
        if (c < '0' || c > '9') {
            os << "error: '" << args[i] << "' is not a non-negative decimal number\nusage: " << usage << "\n";
            return false;
        }
        v = v * 10 + static_cast<uint64_t>(c - '0');
        if (v > max) {
            os << "error: " << args[i] << " does not fit the field\nusage: " << usage << "\n";
            return false;
        }
    }
    out = v;
    return true;
}

bool PickU8(const std::vector<std::string> &args, size_t i, const char *usage, uint8_t &out, std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(args, i, 0xff, usage, v, os)) return false;
    out = static_cast<uint8_t>(v);
    return true;
}

bool PickU16(const std::vector<std::string> &args, size_t i, const char *usage, uint16_t &out, std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(args, i, 0xffff, usage, v, os)) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool PickText(const std::vector<std::string> &args, size_t i, size_t max, const char *what, const char *usage,
              std::string &out, std::ostream &os) {
    if (i >= args.size()) {
        os << "usage: " << usage << "\n";
        return false;
    }
    if (args[i].size() > max) {
        os << "error: " << what << " must be at most " << max << " bytes\nusage: " << usage << "\n";
        return false;
    }
    out = args[i];
    return true;
}

Verb Make(const std::string &name, bool writes,
          std::function<int(Link &, const std::vector<std::string> &, std::ostream &)> run) {
    Verb v;
    v.plugin = "sr-statistics";
    v.name = name;
    v.writes = writes;
    v.run = std::move(run);
    return v;
}

// The wait ended without the answer: the link closing under it is reported as such, not as a missing answer.
int NoAnswer(Link &link, std::ostream &out, bool json, const char *verb, uint16_t want) {
    if (!link.connected()) return Fail(out, json, "sr-statistics", verb, "the session is closed", 1);
    return Fail(out, json, "sr-statistics", verb,
                "no answer (" + OpcodeText(want) + ") within " + std::to_string(kAnswerTimeoutMs / 1000) + " s", 1);
}

int RelayFailed(std::ostream &out, bool json, const char *verb, const silkroad::net::Packet &pkt) {
    RelayError f;
    std::string why;
    if (!ParseRelayError(pkt, f, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed relay failure: ", why), 1);
    }
    return Fail(out, json, nullptr, nullptr,
                Cat("the GlobalManager could not relay ", OpcodeText(f.opcode), " to body ", f.body_id), 1);
}

// sr-statistics report <body-id> <kind> [args...] -- the per-kind argument grammar of the 13 report kinds.
int RunReport(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage =
        "sr-statistics report <body-id> <kind> [value] [date1] [date2]  (kind 2: value 1..127; kind 3: date;"
        " kind 8: begin end; kind 0xd: value 10..60, begin, end; dates are \"Y-M-D hh:mm:ss\", for example"
        " \"2026-12-1 00:00:00\")";
    uint16_t body_id = 0;
    uint8_t kind = 0;
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (!PickU8(a, 1, usage, kind, out)) return 2;
    StatisticsQuery q;
    q.kind = kind;
    size_t next = 2;   // the next positional argument
    switch (kind) {
    case kKindLevelDistribution: {
        uint8_t v = 0;
        if (!PickU8(a, next++, usage, v, out)) return 2;
        if (v < 1 || v > 127) {   // "Distribution value is 1 ~ 127"
            out << "error: the distribution value must be 1..127\nusage: " << usage << "\n";
            return 2;
        }
        q.distribution = v;
        break;
    }
    case kKindCharLastLogout:
        if (!PickText(a, next++, 64, "date", usage, q.date1, out)) return 2;
        break;
    case kKindCashItemRanking:
        if (!PickText(a, next++, 64, "date1", usage, q.date1, out)) return 2;
        if (!PickText(a, next++, 64, "date2", usage, q.date2, out)) return 2;
        break;
    case kKindGoldIncrementByTrade: {
        uint8_t v = 0;
        if (!PickU8(a, next++, usage, v, out)) return 2;
        if (v < 10 || v > 60) {   // "Time Resolution must be 10 ~ 60."
            out << "error: the time resolution must be 10..60\nusage: " << usage << "\n";
            return 2;
        }
        q.resolution = v;
        if (!PickText(a, next++, 64, "date1", usage, q.date1, out)) return 2;
        if (!PickText(a, next++, 64, "date2", usage, q.date2, out)) return 2;
        break;
    }
    default:   // kinds 4, 5, 7 and 10 take no argument: retail always sends 100 (4, 7, 10) or 5 (5)
        break;
    }
    if (a.size() > next) {
        out << "error: too many arguments for kind " << unsigned(kind) << "\nusage: " << usage << "\n";
        return 2;
    }
    const silkroad::net::Packet req = BuildStatisticsQuery(q);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "the dates do not fit their u16 length fields", 2);
    }
    if (!link.SendToShard(body_id, req)) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer = WaitFor(link, {kOpReportResult, kOpRelayError}, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, "report", kOpReportResult);
    if (answer->pkt.opcode == kOpRelayError) return RelayFailed(out, json, "report", answer->pkt);
    ReportResult res;
    std::string why;
    if (!ParseReport(answer->pkt, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8005 answer: ", why), 1);
    }
    if (res.result == 2) {   // retail prints "query error : <text>"
        const std::string text = ReportErrorText(res.error_code);
        if (json) {
            out << "{\"plugin\":\"sr-statistics\",\"verb\":\"report\",\"ok\":false,\"result\":2,\"error_code\":"
                << unsigned(res.error_code) << ",\"error_text\":" << JsonString(text) << "}\n";
        } else {
            out << "sr-statistics report: the shard reported a query error, error code " << unsigned(res.error_code)
                << " (" << text << ")\n";
        }
        return 1;
    }
    if (json) {
        out << "{\"plugin\":\"sr-statistics\",\"verb\":\"report\",\"ok\":true,\"result\":" << unsigned(res.result)
            << ",\"kind\":" << unsigned(res.kind) << ",\"rows\":[";
        for (size_t i = 0; i < res.rows.size(); ++i) {
            if (i) out << ",";
            LastLogoutRecord ll;
            out << "{\"name\":" << JsonString(res.rows[i].name) << ",\"detail\":"
                << JsonString(res.rows[i].detail);
            if (res.kind == kKindCharLastLogout && DecodeLastLogout(res.rows[i], ll)) {
                out << ",\"begin_time\":" << JsonString(ll.begin_time) << ",\"end_time\":" << JsonString(ll.end_time)
                    << ",\"begin_level\":" << unsigned(ll.begin_level) << ",\"end_level\":" << unsigned(ll.end_level)
                    << ",\"logout_count\":" << ll.logout_count << ",\"total_count\":" << ll.total_count;
            }
            out << ",\"bytes\":\"" << Hex(res.rows[i].bytes) << "\"}";
        }
        out << "]}\n";
        return 0;
    }
    out << "sr-statistics report: kind " << unsigned(res.kind) << ", " << res.rows.size() << " row(s)\n";
    for (const ReportRow &row : res.rows) {
        LastLogoutRecord ll;
        if (res.kind == kKindCharLastLogout && DecodeLastLogout(row, ll)) {
            out << "  " << ll.begin_time << " -- " << ll.end_time << "  levels " << unsigned(ll.begin_level) << "-"
                << unsigned(ll.end_level) << "  logouts " << ll.logout_count << "  total " << ll.total_count << "  ["
                << Hex(row.bytes) << "]\n";
            continue;
        }
        out << "  ";
        if (!row.name.empty()) out << SafeText(row.name);
        if (!row.detail.empty()) out << " -- " << SafeText(row.detail);
        out << "  [" << Hex(row.bytes) << "]\n";
    }
    return 0;
}

}  // namespace

void RegisterSrStatisticsVerbs() {
    RegisterVerb(Make("report", false, RunReport));
}

}  // namespace sr_statistics

}  // namespace silkroad::smc