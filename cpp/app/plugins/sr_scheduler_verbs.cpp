// sr_scheduler: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_scheduler.cpp.

#include "silkroad/smc/plugins/sr_scheduler.h"
#include "plugins/sr_scheduler_verbs.h"

#include "cli.h"
#include "silkroad/smc/link.h"
#include "text_safe.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc {

namespace sr_scheduler {

namespace {

constexpr int kAnswerTimeoutMs = 10000;

}  // namespace

namespace {

// The shared "one answer" state. The handler holds a copy of the shared_ptr, so a handler left registered
// after the verb returns can never touch a destroyed object.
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

// The verb's own arguments without the "--json" flag RunCli appends, so an optional trailing positional can
// never swallow it.
std::vector<std::string> Positional(const std::vector<std::string> &args) {
    std::vector<std::string> out;
    for (const std::string &a : args) {
        if (a != "--json") out.push_back(a);
    }
    return out;
}

std::string OpcodeText(uint16_t op) {
    static const char *digits = "0123456789abcdef";
    std::string s = "0x";
    for (int shift = 12; shift >= 0; shift -= 4) s.push_back(digits[(op >> shift) & 0xf]);
    return s;
}

// Positional decimal argument -> value, with a usage line on failure.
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

bool PickU16(const std::vector<std::string> &args, size_t i, const char *usage, uint16_t &out, std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(args, i, 0xffff, usage, v, os)) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool PickU32(const std::vector<std::string> &args, size_t i, const char *usage, uint32_t &out, std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(args, i, 0xffffffffu, usage, v, os)) return false;
    out = static_cast<uint32_t>(v);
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
    v.plugin = "sr-scheduler";
    v.name = name;
    v.writes = writes;
    v.run = std::move(run);
    return v;
}

// The wait ended without the answer: the link closing under it is reported as such, not as a missing answer.
int NoAnswer(Link &link, std::ostream &out, bool json, const char *verb, uint16_t want) {
    if (!link.connected()) return Fail(out, json, "sr-scheduler", verb, "the session is closed", 1);
    return Fail(out, json, "sr-scheduler", verb,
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

// Sends one relayed inner request and returns the answer (or handles the relay failure / the timeout).
// `sent` is false when the session is closed.
enum class Wait { kGot, kRelayFailed, kTimeout, kClosed, kBadRequest };

Wait SendAndWait(Link &link, uint16_t body_id, const silkroad::net::Packet &inner, uint16_t want_opcode,
                 silkroad::net::Packet &answer) {
    if (inner.opcode == 0) return Wait::kBadRequest;   // the request did not fit its field widths
    if (!link.SendToShard(body_id, inner)) return Wait::kClosed;
    const auto state = WaitFor(link, {want_opcode, kOpRelayError}, kAnswerTimeoutMs);
    if (!state->got) return link.connected() ? Wait::kTimeout : Wait::kClosed;
    answer = state->pkt;
    if (answer.opcode == kOpRelayError) return Wait::kRelayFailed;
    return Wait::kGot;
}

int HandleFailure(Link &link, std::ostream &out, bool json, const char *verb, Wait w, uint16_t want) {
    switch (w) {
    case Wait::kRelayFailed: return 1;   // the caller reports the 0xb203 itself
    case Wait::kTimeout: return NoAnswer(link, out, json, verb, want);
    case Wait::kClosed: return Fail(out, json, "sr-scheduler", verb, "the session is closed", 1);
    case Wait::kBadRequest: return Fail(out, json, "sr-scheduler", verb, "the request does not fit its field widths", 1);
    case Wait::kGot: break;
    }
    return 0;
}

// "2026-12-11 01:06:12" of a shard clock (seconds since 1970, UTC).
std::string ClockText(uint32_t seconds) {
    const int64_t days = seconds / 86400;
    const int64_t rest = seconds % 86400;
    // civil date from days since 1970-01-01
    int64_t z = days + 719468;
    const int64_t era = z / 146097;
    const int64_t doe = z - era * 146097;
    const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const int64_t mp = (5 * doy + 2) / 153;
    const int64_t d = doy - (153 * mp + 2) / 5 + 1;
    const int64_t m = mp + (mp < 10 ? 3 : -9);
    y += m <= 2;
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d", static_cast<int>(y), static_cast<int>(m),
                  static_cast<int>(d), static_cast<int>(rest / 3600), static_cast<int>(rest % 3600 / 60),
                  static_cast<int>(rest % 60));
    return buf;
}

// 0x8019 -- the schedule-definition list of one shard.
int PrintDefineList(std::ostream &out, bool json, const char *verb, const silkroad::net::Packet &pkt) {
    DefineListResult res;
    std::string why;
    if (!ParseDefineList(pkt, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8019 answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-scheduler\",\"verb\":\"" << verb << "\",\"ok\":true,\"result\":" << unsigned(res.result)
            << ",\"server_time\":" << res.server_time << ",\"definitions\":[";
        for (size_t i = 0; i < res.rows.size(); ++i) {
            if (i) out << ",";
            out << "{\"index\":" << res.rows[i].index << ",\"name\":" << JsonString(res.rows[i].name)
                << ",\"description\":" << JsonString(res.rows[i].description) << "}";
        }
        out << "]}\n";
        return 0;
    }
    out << "sr-scheduler " << verb << ": " << res.rows.size() << " definition(s), shard time "
        << ClockText(res.server_time) << " UTC\n";
    for (const DefineRow &row : res.rows) {
        out << "  [" << row.index << "] " << SafeText(row.name);
        if (!row.description.empty()) out << " -- " << SafeText(row.description);
        out << "\n";
    }
    return 0;
}

int RunDefines(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "sr-scheduler defines <body-id>   (reads the schedule definitions of the shard; 0x4019 has no payload)";
    uint16_t body_id = 0;
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (a.size() > 1) {
        out << "error: this verb takes only the body id\nusage: " << usage << "\n";
        return 2;
    }
    silkroad::net::Packet answer;
    const Wait w = SendAndWait(link, body_id, BuildScheduleDefineList(), kOpDefineListResult, answer);
    if (w == Wait::kRelayFailed) return RelayFailed(out, json, "defines", answer);
    if (const int rc = HandleFailure(link, out, json, "defines", w, kOpDefineListResult)) return rc;
    return PrintDefineList(out, json, "defines", answer);
}

// Deletes one schedule. The retail console asks for a confirmation first; the console verb needs --yes.
int RunDelete(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "sr-scheduler delete <body-id> <define-index-u32> <schedule-index-u32>   (deletes that schedule "
                        "on the shard; needs --yes)";
    uint16_t body_id = 0;
    uint32_t define_index = 0, schedule_index = 0;
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (!PickU32(a, 1, usage, define_index, out)) return 2;
    if (!PickU32(a, 2, usage, schedule_index, out)) return 2;
    if (a.size() > 3) {
        out << "error: this verb takes three arguments\nusage: " << usage << "\n";
        return 2;
    }
    silkroad::net::Packet answer;
    const Wait w = SendAndWait(link, body_id, BuildScheduleDelete(define_index, schedule_index), kOpActionResult, answer);
    if (w == Wait::kRelayFailed) return RelayFailed(out, json, "delete", answer);
    if (const int rc = HandleFailure(link, out, json, "delete", w, kOpActionResult)) return rc;
    ActionAnswer res;
    std::string why;
    if (!ParseActionAnswer(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x801b answer: ", why), 1);
    }
    if (res.result != 1) {
        return Fail(out, json, "sr-scheduler", "delete",
                    Cat("the shard did not delete schedule ", schedule_index, " (answer result ", unsigned(res.result), ")"), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-scheduler\",\"verb\":\"delete\",\"ok\":true,\"define_index\":" << define_index
            << ",\"schedule_index\":" << schedule_index << "}\n";
    } else {
        out << "sr-scheduler delete: schedule " << schedule_index << " of definition " << define_index << " deleted\n";
    }
    return 0;
}

const char *TypeName(uint32_t type) {
    switch (type) {
    case 1: return "every day";
    case 2: return "every N days on a day of the month";
    case 3: return "every week";
    case 4: return "every N weeks";
    case 5: return "every month, weekday of a week";
    case 6: return "every month, day";
    case 7: return "every N months, weekday of a week";
    case 8: return "every N months, day";
    case 9: return "every N minutes, active M minutes";
    case 10: return "at once";
    default: return "unknown";
    }
}

int RunSchedules(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "sr-scheduler schedules <body-id> <define-index-u32>   (the index of a row of 'defines')";
    uint16_t body_id = 0;
    uint32_t define_index = 0;
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (!PickU32(a, 1, usage, define_index, out)) return 2;
    silkroad::net::Packet answer;
    const Wait w = SendAndWait(link, body_id, BuildScheduleList(define_index), kOpScheduleListResult, answer);
    if (w == Wait::kRelayFailed) return RelayFailed(out, json, "schedules", answer);
    if (const int rc = HandleFailure(link, out, json, "schedules", w, kOpScheduleListResult)) return rc;
    ScheduleListResult res;
    std::string why;
    if (!ParseScheduleList(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x801a answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-scheduler\",\"verb\":\"schedules\",\"ok\":true,\"result\":" << unsigned(res.result)
            << ",\"schedules\":[";
        for (size_t i = 0; i < res.rows.size(); ++i) {
            const ScheduleRecord &r = res.rows[i];
            if (i) out << ",";
            out << "{\"schedule_index\":" << r.schedule_index << ",\"define_index\":" << r.define_index
                << ",\"start\":\"" << FormatScheduleTime(r.start) << "\",\"end\":\"" << FormatScheduleTime(r.end)
                << "\",\"type\":" << r.type << ",\"type_data\":" << r.type_data
                << ",\"day_of_week\":" << unsigned(r.day_of_week) << ",\"day\":" << unsigned(r.day)
                << ",\"week\":" << unsigned(r.week) << ",\"month\":" << unsigned(r.month) << ",\"start_time\":\""
                << unsigned(r.start_hour) << ":" << unsigned(r.start_minute) << ":" << unsigned(r.start_second)
                << "\",\"duration_seconds\":" << r.duration_seconds << ",\"repeat_minutes\":" << r.repeat_minutes
                << ",\"active_minutes\":" << r.active_minutes << ",\"param\":" << JsonString(ParamText(r))
                << ",\"description\":" << JsonString(DescriptionText(r)) << "}";
        }
        out << "]}\n";
        return 0;
    }
    out << "sr-scheduler schedules: " << res.rows.size() << " schedule(s) of definition " << define_index << "\n";
    for (const ScheduleRecord &r : res.rows) {
        out << "  [" << r.schedule_index << "] type " << r.type << " (" << TypeName(r.type) << ") from "
            << FormatScheduleTime(r.start) << " to " << FormatScheduleTime(r.end) << ", start "
            << unsigned(r.start_hour) << ":" << unsigned(r.start_minute) << ":" << unsigned(r.start_second)
            << ", duration " << r.duration_seconds << " s, type data " << r.type_data << ", weekday "
            << unsigned(r.day_of_week) << " day " << unsigned(r.day) << " week " << unsigned(r.week) << " month "
            << unsigned(r.month) << ", repeat " << r.repeat_minutes << " min, active " << r.active_minutes << " min";
        const std::string param = ParamText(r), desc = DescriptionText(r);
        if (!param.empty()) out << ", param " << SafeText(param);
        if (!desc.empty()) out << " -- " << SafeText(desc);
        out << "\n";
    }
    return 0;
}

int RunLog(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "sr-scheduler log <body-id> <begin \"YYYY-MM-DD hh:mm:ss\"> <end>";
    uint16_t body_id = 0;
    std::string begin, end;
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (!PickText(a, 1, 0xffff, "begin time", usage, begin, out)) return 2;
    if (!PickText(a, 2, 0xffff, "end time", usage, end, out)) return 2;
    const silkroad::net::Packet req = BuildScheduleLog(begin, end);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "the time strings do not fit their u16 length fields", 2);
    }
    silkroad::net::Packet answer;
    const Wait w = SendAndWait(link, body_id, req, kOpLogResult, answer);
    if (w == Wait::kRelayFailed) return RelayFailed(out, json, "log", answer);
    if (const int rc = HandleFailure(link, out, json, "log", w, kOpLogResult)) return rc;
    LogResult res;
    std::string why;
    if (!ParseLogList(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8020 answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-scheduler\",\"verb\":\"log\",\"ok\":" << (res.result == 1 ? "true" : "false")
            << ",\"result\":" << unsigned(res.result) << ",\"rows\":[";
        for (size_t i = 0; i < res.rows.size(); ++i) {
            const LogRow &r = res.rows[i];
            if (i) out << ",";
            out << "{\"log_index\":" << r.log_index << ",\"server_type\":" << JsonString(r.server_type)
                << ",\"server_body_id\":" << r.server_body_id << ",\"define_name\":" << JsonString(r.define_name)
                << ",\"schedule_index\":" << r.schedule_index
                << ",\"occurrence_type\":" << JsonString(r.occurrence_type) << ",\"occurrence_time\":\""
                << FormatScheduleTime(ScheduleTimeFromBytes(r.occurrence_time)) << "\"}";
        }
        out << "]}\n";
    } else {
        out << "sr-scheduler log: result " << unsigned(res.result) << ", " << res.rows.size() << " row(s)\n";
        if (res.result != 1) out << "  the server reported \"Result is Failed !!\"\n";
        for (const LogRow &r : res.rows) {
            out << "  log " << r.log_index << " " << SafeText(r.server_type) << " body " << r.server_body_id
                << " define \"" << SafeText(r.define_name) << "\" schedule " << r.schedule_index << " "
                << SafeText(r.occurrence_type) << " at " << FormatScheduleTime(ScheduleTimeFromBytes(r.occurrence_time)) << "\n";
        }
    }
    return res.result == 1 ? 0 : 1;
}

}  // namespace

void RegisterSrSchedulerVerbs() {
    RegisterVerb(Make("defines", false, RunDefines));
    RegisterVerb(Make("schedules", false, RunSchedules));
    RegisterVerb(Make("delete", true, RunDelete));
    RegisterVerb(Make("log", false, RunLog));
}

}  // namespace sr_scheduler

}  // namespace silkroad::smc