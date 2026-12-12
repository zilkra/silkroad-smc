// sr_user_log: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_user_log.cpp.

#include "smc/plugins/sr_user_log.h"
#include "smc/plugins/sr_user_log_verbs.h"

#include "smc/cli.h"
#include "smc/link.h"
#include "smc/text_safe.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace smc::sr_user_log {

namespace {

constexpr int kAnswerTimeoutMs = 10000;

std::string OpcodeText(uint16_t op) {
    static const char *digits = "0123456789abcdef";
    std::string s = "0x";
    for (int shift = 12; shift >= 0; shift -= 4) s.push_back(digits[(op >> shift) & 0xf]);
    return s;
}

std::string Hex(const std::vector<uint8_t> &b, size_t max_bytes = 0) {
    static const char *digits = "0123456789abcdef";
    std::string s;
    const size_t n = max_bytes ? std::min(max_bytes, b.size()) : b.size();
    for (size_t i = 0; i < n; ++i) {
        if (i) s.push_back(' ');
        s.push_back(digits[b[i] >> 4]);
        s.push_back(digits[b[i] & 0xf]);
    }
    if (max_bytes && b.size() > max_bytes) s += " ...";
    return s;
}

// The verb's own arguments without the "--json" flag RunCli appends.
std::vector<std::string> Positional(const std::vector<std::string> &args) {
    std::vector<std::string> out;
    for (const std::string &a : args) {
        if (a != "--json") out.push_back(a);
    }
    return out;
}

bool PickU64(const std::vector<std::string> &args, size_t i, unsigned long long max, const std::string &usage,
             unsigned long long &out, std::ostream &os) {
    if (i >= args.size() || args[i].empty()) {
        os << "usage: " << usage << "\n";
        return false;
    }
    unsigned long long v = 0;
    for (char c : args[i]) {
        if (c < '0' || c > '9') {
            os << "error: '" << args[i] << "' is not a non-negative decimal number\nusage: " << usage << "\n";
            return false;
        }
        v = v * 10 + static_cast<unsigned long long>(c - '0');
        if (v > max) {
            os << "error: " << args[i] << " does not fit the field\nusage: " << usage << "\n";
            return false;
        }
    }
    out = v;
    return true;
}

bool PickU8(const std::vector<std::string> &args, size_t i, const std::string &usage, uint8_t &out,
            std::ostream &os) {
    unsigned long long v = 0;
    if (!PickU64(args, i, 0xff, usage, v, os)) return false;
    out = static_cast<uint8_t>(v);
    return true;
}

bool PickU16(const std::vector<std::string> &args, size_t i, const std::string &usage, uint16_t &out,
             std::ostream &os) {
    unsigned long long v = 0;
    if (!PickU64(args, i, 0xffff, usage, v, os)) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool PickU32(const std::vector<std::string> &args, size_t i, const std::string &usage, uint32_t &out,
             std::ostream &os) {
    unsigned long long v = 0;
    if (!PickU64(args, i, 0xffffffffull, usage, v, os)) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

bool PickText(const std::vector<std::string> &args, size_t i, const std::string &usage, std::string &out,
              std::ostream &os) {
    if (i >= args.size()) {
        os << "usage: " << usage << "\n";
        return false;
    }
    if (args[i].size() > 0xffff) {
        os << "error: argument " << i + 1 << " does not fit the u16 length prefix\nusage: " << usage << "\n";
        return false;
    }
    out = args[i];
    return true;
}

// ---- one relay/direct exchange -----------------------------------------------------------------—

enum class ExchangeResult { Got, NoAnswer, RelayFailed, Closed };

ExchangeResult Exchange(Link &link, bool relay, uint16_t body_id, const silkroad::net::Packet &req, uint16_t want,
                        silkroad::net::Packet &answer) {
    bool got = false;
    uint16_t got_op = 0;
    HandlerScope scope(link);   // the handlers below capture this frame
    scope.Add(want);
    scope.Add(kOpRelayError);
    link.On(want, [&](const silkroad::net::Packet &p) {
        if (got) return;
        answer = p;
        got = true;
        got_op = want;
    });
    link.On(kOpRelayError, [&](const silkroad::net::Packet &p) {
        if (got) return;
        answer = p;
        got = true;
        got_op = kOpRelayError;
    });
    if (relay ? !link.SendToShard(body_id, req) : !link.Send(req)) return ExchangeResult::Closed;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kAnswerTimeoutMs);
    while (!got && std::chrono::steady_clock::now() < deadline) {
        if (!link.Pump(50) && !link.connected()) return ExchangeResult::Closed;
    }
    if (!got) return ExchangeResult::NoAnswer;
    return got_op == kOpRelayError ? ExchangeResult::RelayFailed : ExchangeResult::Got;
}

// Prints the transport-level failures Exchange can report; true when the verb must stop.
bool ExplainFailure(ExchangeResult r, uint16_t want, bool json, const char *verb, std::ostream &out) {
    switch (r) {
    case ExchangeResult::Got:
        return false;
    case ExchangeResult::Closed:
        Fail(out, json, "sr-user-log", verb, "the session is closed", 1);
        return true;
    case ExchangeResult::NoAnswer:
        Fail(out, json, "sr-user-log", verb,
             Cat("no answer (", OpcodeText(want), ") within ", kAnswerTimeoutMs / 1000, " s"), 1);
        return true;
    case ExchangeResult::RelayFailed:
        Fail(out, json, "sr-user-log", verb, "the GlobalManager could not relay the request to that body", 1);
        return true;
    }
    return true;
}

int RunCashLog(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string usage = "sr-user-log cash <body-id-u16> <text1> <text2> <text3>";
    uint16_t body_id = 0;
    std::string t1, t2, t3;
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (!PickText(a, 1, usage, t1, out)) return 2;
    if (!PickText(a, 2, usage, t2, out)) return 2;
    if (!PickText(a, 3, usage, t3, out)) return 2;
    const silkroad::net::Packet req = BuildCashLogQuery(t1, t2, t3);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "a string does not fit its u16 length prefix", 1);
    }
    silkroad::net::Packet answer;
    const ExchangeResult r = Exchange(link, true, body_id, req, kOpCashLogAnswer, answer);
    if (ExplainFailure(r, kOpCashLogAnswer, json, "cash", out)) return 1;
    CashLogResult res;
    std::string why;
    if (!ParseCashLog(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x800b answer: ", why, " [body ", Hex(answer.body, 96), "]"), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-user-log\",\"verb\":\"cash\",\"opcode\":\"0x800b\",\"result\":"
            << static_cast<unsigned>(res.result) << ",\"ok\":" << (res.result == kQueryFailed ? "false" : "true")
            << ",\"count\":" << res.records.size() << ",\"records\":[";
        for (size_t i = 0; i < res.records.size(); ++i) {
            const CashLogRecord &rec = res.records[i];
            if (i) out << ',';
            out << "{\"date\":[" << rec.date[0] << ',' << rec.date[1] << ',' << rec.date[2] << ',' << rec.date[3]
                << ',' << rec.date[4] << "],\"raw\":\"" << Hex(rec.raw) << "\"}";
        }
        out << "]}\n";
    } else if (res.result == kQueryFailed) {
        out << "query error : db query failed\n";   // SR_UserLog.dll
    } else {
        out << "cash log: " << res.records.size() << " record(s)\n";
        for (size_t i = 0; i < res.records.size(); ++i) {
            const CashLogRecord &rec = res.records[i];
            out << "  " << i << ": " << rec.date[0] << '-' << rec.date[1] << '-' << rec.date[2] << ' '
                << rec.date[3] << ':' << rec.date[4] << " (" << rec.raw.size() << " bytes) "
                << Hex(rec.raw, 32) << "\n";
        }
    }
    return res.result == kQueryFailed ? 1 : 0;
}

std::string FormatLogTime(const LogTimestamp &t) {
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u.%03u", t.year, t.month, t.day, t.hour, t.minute,
                  t.second, t.fraction_ns / 1000000u);
    return buf;
}

int RunGameLog(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string usage =
        "sr-user-log game <body-id-u16> <selector-a-u8> <selector-b-u8> <text1> <text2> <text3> <text4> [limit-u32] [--marker]";
    uint16_t body_id = 0;
    GameLogQuery q;
    q.has_marker = HasFlag(args, "--marker");   // the :15900 send site only
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (!PickU8(a, 1, usage, q.selector_a, out)) return 2;
    if (!PickU8(a, 2, usage, q.selector_b, out)) return 2;
    if (!PickText(a, 3, usage, q.text1, out)) return 2;
    if (!PickText(a, 4, usage, q.text2, out)) return 2;
    if (!PickText(a, 5, usage, q.text3, out)) return 2;
    if (!PickText(a, 6, usage, q.text4, out)) return 2;
    if (a.size() > 7) {
        if (!PickU32(a, 7, usage, q.limit, out)) return 2;
        q.has_limit = true;
    }
    const silkroad::net::Packet req = BuildGameLogQuery(q);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "a string does not fit its u16 length prefix", 1);
    }
    silkroad::net::Packet answer;
    const ExchangeResult r = Exchange(link, true, body_id, req, kOpGameLogAnswer, answer);
    if (ExplainFailure(r, kOpGameLogAnswer, json, "game", out)) return 1;
    GameLogResult res;
    std::string why;
    if (!ParseGameLog(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8001 answer: ", why, " [body ", Hex(answer.body, 96), "]"), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-user-log\",\"verb\":\"game\",\"opcode\":\"0x8001\",\"result\":"
            << static_cast<unsigned>(res.result) << ",\"ok\":" << (res.result == kQueryFailed ? "false" : "true")
            << ",\"error_byte\":" << static_cast<unsigned>(res.extra) << ",\"type\":" << static_cast<unsigned>(res.type)
            << ",\"unused\":" << static_cast<unsigned>(res.unused)
            << ",\"count\":" << res.count << ",\"records\":[";
        for (size_t i = 0; i < res.records.size(); ++i) {
            const GameLogRecord &rec = res.records[i];
            if (i) out << ',';
            out << "{\"type\":" << static_cast<unsigned>(rec.type) << ",\"head\":\"" << Hex(rec.head)
                << "\",\"text1\":" << JsonString(rec.text1) << ",\"text2\":" << JsonString(rec.text2)
                << ",\"tail\":\"" << Hex(rec.tail) << "\"";
            CharEventFields ce;
            ItemEventFields ie;
            if (DecodeCharEvent(rec, ce)) {
                out << ",\"time\":\"" << FormatLogTime(ce.time) << "\",\"event_id\":" << static_cast<unsigned>(ce.event_id)
                    << ",\"data1\":" << ce.data1 << ",\"data2\":" << ce.data2;
            } else if (DecodeItemEvent(rec, ie)) {
                out << ",\"time\":\"" << FormatLogTime(ie.time) << "\",\"serial\":" << ie.serial
                    << ",\"item_ref_id\":" << ie.item_ref_id << ",\"data\":" << ie.data
                    << ",\"storage\":" << static_cast<unsigned>(ie.target_storage)
                    << ",\"operation\":" << static_cast<unsigned>(ie.operation)
                    << ",\"slot_from\":" << static_cast<unsigned>(ie.slot_from)
                    << ",\"slot_to\":" << static_cast<unsigned>(ie.slot_to) << ",\"gold\":" << ie.gold;
            }
            out << "}";
        }
        out << "],\"tail\":" << (res.has_tail ? JsonString(res.tail) : std::string("null")) << "}\n";
    } else if (res.result == kQueryFailed) {
        out << "query error : unknown (error byte " << static_cast<unsigned>(res.extra) << ")\n";   // :16295
    } else {
        out << "game log: " << res.records.size() << " record(s), type " << static_cast<unsigned>(res.type)
            << "\n";
        for (size_t i = 0; i < res.records.size(); ++i) {
            const GameLogRecord &rec = res.records[i];
            out << "  " << i << ": ";
            CharEventFields ce;
            ItemEventFields ie;
            if (DecodeCharEvent(rec, ce)) {
                out << FormatLogTime(ce.time) << " event " << static_cast<unsigned>(ce.event_id) << " data " << ce.data1
                    << ' ' << ce.data2 << " | ";
            } else if (DecodeItemEvent(rec, ie)) {
                out << FormatLogTime(ie.time) << " serial " << ie.serial << " item " << ie.item_ref_id << " data "
                    << ie.data << " storage " << static_cast<unsigned>(ie.target_storage) << " op "
                    << static_cast<unsigned>(ie.operation) << " slot " << static_cast<unsigned>(ie.slot_from) << "->"
                    << static_cast<unsigned>(ie.slot_to) << " gold " << ie.gold << " | ";
            }
            out << SafeText(rec.text1);
            if (!rec.text2.empty()) out << " | " << SafeText(rec.text2);
            out << "\n";
        }
        if (res.has_tail) out << "  note: " << SafeText(res.tail) << "\n";
    }
    return res.result == kQueryFailed ? 1 : 0;
}

int RunServerEventLog(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string usage =
        "sr-user-log event <body-id-u16> <cursor-u32> <server-event-id-u32> <field3-u8> <from-time> <to-time>";
    uint16_t body_id = 0;
    uint32_t f1 = 0, f2 = 0;
    uint8_t f3 = 0;
    std::string t1, t2;
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (!PickU32(a, 1, usage, f1, out)) return 2;
    if (!PickU32(a, 2, usage, f2, out)) return 2;
    if (!PickU8(a, 3, usage, f3, out)) return 2;
    if (!PickText(a, 4, usage, t1, out)) return 2;
    if (!PickText(a, 5, usage, t2, out)) return 2;
    const silkroad::net::Packet req = BuildServerEventLogQuery(f1, f2, f3, t1, t2);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "a string does not fit its u16 length prefix", 1);
    }
    silkroad::net::Packet answer;
    const ExchangeResult r = Exchange(link, true, body_id, req, kOpServerEventLogAnswer, answer);
    if (ExplainFailure(r, kOpServerEventLogAnswer, json, "event", out)) return 1;
    ServerEventLogResult res;
    std::string why;
    if (!ParseServerEventLog(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8018 answer: ", why, " [body ", Hex(answer.body, 96), "]"), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-user-log\",\"verb\":\"event\",\"opcode\":\"0x8018\",\"result\":"
            << static_cast<unsigned>(res.result) << ",\"ok\":" << (res.result == kQueryFailed ? "false" : "true")
            << ",\"count\":" << static_cast<unsigned>(res.count) << ",\"records\":[";
        for (size_t i = 0; i < res.records.size(); ++i) {
            const ServerEventLogRecord &rec = res.records[i];
            if (i) out << ',';
            out << "{\"id\":" << rec.id << ",\"data\":\"" << Hex(rec.data) << "\",\"time\":\"" << FormatLogTime(DecodeLogTimestamp(rec.data, 0)) << "\",\"serverEventId\":"
                << rec.server_event_id << ",\"logType\":" << static_cast<unsigned>(rec.log_type)
                << ",\"text\":" << JsonString(rec.text) << "}";
        }
        out << "],\"tail\":" << (res.has_tail ? JsonString(res.tail) : std::string("null")) << "}\n";
    } else if (res.result == kQueryFailed) {
        out << "query ServerEventLog failed\n";   // :24575
    } else {
        out << "server event log: " << res.records.size() << " record(s)\n";
        for (const ServerEventLogRecord &rec : res.records) {
            out << "  " << rec.id << ": " << FormatLogTime(DecodeLogTimestamp(rec.data, 0)) << " event " << rec.server_event_id
                << " type " << static_cast<unsigned>(rec.log_type) << " | " << SafeText(rec.text) << "\n";
        }
        if (res.has_tail) out << "  note: " << SafeText(res.tail) << "\n";
    }
    return res.result == kQueryFailed ? 1 : 0;
}

int RunSiegeLog(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string usage = "sr-user-log siege <body-id-u16> <fortress-id-u32> <category-u8> <from-time> <to-time>";
    uint16_t body_id = 0;
    uint32_t f1 = 0;
    uint8_t f2 = 0;
    std::string t1, t2;
    if (!PickU16(a, 0, usage, body_id, out)) return 2;
    if (!PickU32(a, 1, usage, f1, out)) return 2;
    if (!PickU8(a, 2, usage, f2, out)) return 2;
    if (!PickText(a, 3, usage, t1, out)) return 2;
    if (!PickText(a, 4, usage, t2, out)) return 2;
    const silkroad::net::Packet req = BuildSiegeLogQuery(f1, f2, t1, t2);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "a string does not fit its u16 length prefix", 1);
    }
    silkroad::net::Packet answer;
    const ExchangeResult r = Exchange(link, true, body_id, req, kOpSiegeLogAnswer, answer);
    if (ExplainFailure(r, kOpSiegeLogAnswer, json, "siege", out)) return 1;
    SiegeLogResult res;
    std::string why;
    if (!ParseSiegeLog(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x800e answer: ", why, " [body ", Hex(answer.body, 96), "]"), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-user-log\",\"verb\":\"siege\",\"opcode\":\"0x800e\",\"result\":"
            << static_cast<unsigned>(res.result) << ",\"ok\":" << (res.result == kQueryFailed ? "false" : "true")
            << ",\"count\":" << res.count << ",\"records\":[";
        for (size_t i = 0; i < res.records.size(); ++i) {
            const SiegeLogRecord &rec = res.records[i];
            if (i) out << ',';
            out << "{\"fortressId\":" << rec.fortress_id << ",\"time\":\"" << FormatLogTime(DecodeLogTimestamp(rec.data, 0))
                << "\",\"data\":\"" << Hex(rec.data) << "\",\"event\":" << static_cast<unsigned>(rec.event)
                << ",\"charId\":" << rec.char_id << ",\"data1\":" << rec.data1 << ",\"data2\":" << rec.data2
                << ",\"text\":" << JsonString(rec.text) << "}";
        }
        out << "],\"tail\":" << (res.has_tail ? JsonString(res.tail) : std::string("null")) << "}\n";
    } else if (res.result == kQueryFailed) {
        out << "query SiegeLog failed\n";   // :25275
    } else {
        out << "siege log: " << res.records.size() << " record(s)\n";
        for (const SiegeLogRecord &rec : res.records) {
            out << "  fortress " << rec.fortress_id << ' ' << FormatLogTime(DecodeLogTimestamp(rec.data, 0)) << " event "
                << static_cast<unsigned>(rec.event) << " char " << rec.char_id << " data " << rec.data1 << ' ' << rec.data2
                << " | " << SafeText(rec.text) << "\n";
        }
        if (res.has_tail) out << "  note: " << SafeText(res.tail) << "\n";
    }
    return res.result == kQueryFailed ? 1 : 0;
}

int RunSmLog(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string usage = "sr-user-log smlog <user-id> <category-u8> <begin-time> <end-time>   (empty user id = every user; category 0 = all)";
    std::string t1, t2, t3;
    uint8_t field = 0;
    if (!PickText(a, 0, usage, t1, out)) return 2;
    if (!PickU8(a, 1, usage, field, out)) return 2;
    if (!PickText(a, 2, usage, t2, out)) return 2;
    if (!PickText(a, 3, usage, t3, out)) return 2;
    const silkroad::net::Packet req = BuildSmLogQuery(t1, field, t2, t3);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "a string does not fit its u16 length prefix", 1);
    }
    silkroad::net::Packet answer;
    const ExchangeResult r = Exchange(link, false, 0, req, kOpSmLogAnswer, answer);
    if (ExplainFailure(r, kOpSmLogAnswer, json, "smlog", out)) return 1;
    SmLogResult res;
    std::string why;
    if (!ParseSmLog(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb404 answer: ", why, " [body ", Hex(answer.body, 96), "]"), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-user-log\",\"verb\":\"smlog\",\"opcode\":\"0xb404\",\"result\":"
            << static_cast<unsigned>(res.result) << ",\"ok\":" << (res.result == kQueryFailed ? "false" : "true")
            << ",\"count\":" << res.records.size() << ",\"records\":[";
        for (size_t i = 0; i < res.records.size(); ++i) {
            const SmLogRecord &rec = res.records[i];
            if (i) out << ',';
            out << "{\"user\":" << JsonString(rec.user_id) << ",\"category\":" << static_cast<unsigned>(rec.category)
                << ",\"text\":" << JsonString(rec.text) << ",\"time\":\"" << FormatLogTime(rec.time)
                << "\",\"raw\":\"" << Hex(rec.raw) << "\"}";
        }
        out << "]}\n";
    } else if (res.result == kQueryFailed) {
        out << "query SMLog failed\n";   // :26447
    } else {
        out << "SMLog: " << res.records.size() << " record(s)\n";
        for (size_t i = 0; i < res.records.size(); ++i) {
            const SmLogRecord &rec = res.records[i];
            out << "  " << i << ": " << FormatLogTime(rec.time) << " " << SafeText(rec.user_id) << " category "
                << static_cast<unsigned>(rec.category) << ": " << SafeText(rec.text) << "\n";
        }
    }
    return res.result == kQueryFailed ? 1 : 0;
}

Verb Make(const std::string &name, std::function<int(Link &, const std::vector<std::string> &, std::ostream &)> run) {
    Verb v;
    v.plugin = "sr-user-log";
    v.name = name;
    v.writes = false;
    v.run = std::move(run);
    return v;
}

}  // namespace

void RegisterSrUserLogVerbs() {
    RegisterVerb(Make("cash", RunCashLog));
    RegisterVerb(Make("game", RunGameLog));
    RegisterVerb(Make("event", RunServerEventLog));
    RegisterVerb(Make("siege", RunSiegeLog));
    RegisterVerb(Make("smlog", RunSmLog));
}

}  // namespace smc::sr_user_log