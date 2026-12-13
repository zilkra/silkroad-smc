// cas: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in cas.cpp.

#include "silkroad/smc/plugins/cas.h"
#include "plugins/cas_verbs.h"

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

namespace cas {

namespace {

constexpr int kAnswerTimeoutMs = 10000;

}  // namespace

namespace {

// The shared "one answer" state. The handlers hold a copy of the shared_ptr, so a handler left
// registered after the verb returns can never touch a destroyed object.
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

// Sends an inner message as retail's CMassiveMsg (0x600D) family: 0x3414 (CAS.dll)
// and 0x7418.
bool SendMassive(Link &link, const silkroad::net::Packet &inner) {
    const std::vector<silkroad::net::Packet> frames = MassiveFrames(inner);
    if (frames.empty()) return false;
    for (const silkroad::net::Packet &f : frames) {
        if (!link.Send(f)) return false;
    }
    return true;
}

// The verb's own arguments without the "--json" flag RunCli appends, so an optional trailing
// positional can never swallow it.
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

// Positional decimal argument -> value, with a usage line on failure.
bool PickU64(const std::vector<std::string> &args, size_t i, uint64_t max, const char *usage,
             uint64_t &out, std::ostream &os) {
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

bool PickU8(const std::vector<std::string> &args, size_t i, const char *usage, uint8_t &out,
            std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(args, i, 0xff, usage, v, os)) return false;
    out = static_cast<uint8_t>(v);
    return true;
}

bool PickU16(const std::vector<std::string> &args, size_t i, const char *usage, uint16_t &out,
             std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(args, i, 0xffff, usage, v, os)) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool PickU32(const std::vector<std::string> &args, size_t i, const char *usage, uint32_t &out,
             std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(args, i, 0xffffffffu, usage, v, os)) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

// A string argument, bounded by both the u16 length prefix and the retail UI's limit.
bool PickText(const std::vector<std::string> &args, size_t i, size_t max, const char *what,
              const char *usage, std::string &out, std::ostream &os) {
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

std::string EventText(uint8_t event) {
    switch (event) {
    case 0: return "accepted";
    case 1: return "denied";
    case 2: return "closed by user";
    case 3: return "open chat";
    default: return "unknown";
    }
}

// The name the console gives an item update code ("Failed To Update [%s]", CAS.dll FUN_1000d260).
const char *UpdateName(uint8_t code) {
    switch (code) {
    case 0: return "Add Item";
    case 1: return "Category";
    case 2: return "Take Charge";
    case 3: return "Drop Charge";
    case 4: return "Unable";
    case 5: return "Processed";
    default: return "unknown";
    }
}

void PrintItemUpdate(std::ostream &out, bool json, const char *verb, const ItemUpdate &u) {
    if (json) {
        out << "{\"plugin\":\"cas\",\"verb\":\"" << verb << "\",\"ok\":" << (u.failed ? "false" : "true") << ",\"code\":"
            << unsigned(u.code) << ",\"update\":\"" << UpdateName(u.code) << "\",\"flag\":" << unsigned(u.flag);
        if (!u.failed && u.code >= 1 && u.code <= 5) out << ",\"cas_index\":" << u.cas_index;
        if (!u.failed && u.code == 1) out << ",\"category\":" << unsigned(u.category);
        if (!u.failed && u.code >= 2 && u.code <= 4) {
            out << ",\"text1\":" << JsonString(u.text1) << ",\"text2\":" << JsonString(u.text2);
        }
        if (!u.failed && u.code == 0) out << ",\"row\":\"" << Hex(u.row) << "\"";
        out << "}\n";
        return;
    }
    out << "cas " << verb << ": " << UpdateName(u.code) << (u.failed ? " FAILED" : "");
    if (!u.failed && u.code >= 1 && u.code <= 5) out << " CAS item " << u.cas_index;
    if (!u.failed && u.code == 1) out << " category " << unsigned(u.category);
    if (!u.failed && u.code >= 2 && u.code <= 4) out << " \"" << SafeText(u.text1) << "\" \"" << SafeText(u.text2) << "\"";
    if (!u.failed && u.code == 0) out << " (" << u.row.size() << " byte(s) of item row)";
    out << "\n";
}

std::string OperationText(uint8_t op) {
    switch (op) {
    case 0: return "invite";
    case 1: return "close";
    case 2: return "chat line";
    default: return "unknown";
    }
}

// Prints a raw answer, plain or JSON.
void PrintRaw(std::ostream &out, bool json, const char *verb, const silkroad::net::Packet &pkt) {
    if (json) {
        out << "{\"plugin\":\"cas\",\"verb\":\"" << verb << "\",\"ok\":true,\"opcode\":\""
            << OpcodeText(pkt.opcode) << "\",\"bytes\":" << pkt.body.size() << ",\"body\":\""
            << Hex(pkt.body) << "\"}\n";
    } else {
        out << "cas " << verb << ": " << pkt.body.size() << " byte(s) from " << OpcodeText(pkt.opcode) << "\n";
        if (!pkt.body.empty()) out << "  body: " << Hex(pkt.body) << "\n";
    }
}

// The wait ended without the answer: the link closing under it is reported as such, not as a missing answer.
int NoAnswer(Link &link, std::ostream &out, bool json, const char *verb, uint16_t want) {
    if (!link.connected()) return Fail(out, json, "cas", verb, "the session is closed", 1);
    return Fail(out, json, "cas", verb,
                "no answer (" + OpcodeText(want) + ") within " + std::to_string(kAnswerTimeoutMs / 1000) + " s", 1);
}

// Reports a 0xb203 relay failure in the verb's output.
int RelayFailed(std::ostream &out, bool json, const char *verb, const silkroad::net::Packet &pkt) {
    RelayError f;
    std::string why;
    if (!ParseRelayError(pkt, f, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed relay failure: ", why), 1);
    }
    return Fail(out, json, nullptr, nullptr,
                Cat("the GlobalManager could not relay ", OpcodeText(f.opcode), " to body ", f.body_id), 1);
}

Verb Make(const std::string &name, bool writes,
          std::function<int(Link &, const std::vector<std::string> &, std::ostream &)> run) {
    Verb v;
    v.plugin = "cas";
    v.name = name;
    v.writes = writes;
    v.run = std::move(run);
    return v;
}

// Sends one relayed inner request and prints the raw answer that arrives (0x8009 / 0x800a).
int RunRelayVerb(Link &link, const std::vector<std::string> &args, std::ostream &out, const char *verb,
                 uint16_t want_result) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string usage = std::string(verb) == "char"
        ? "cas char <body-id> <character-name>"
        : "cas char-flag <body-id> <flag-u8: 1 lookup for a CAS item, 2 lookup to invite the player> <character-name>   "
          "(the console sends only 1 and 2; the answer's last u32 is the character id, 0xffffffff = not found or offline)";
    uint16_t body_id = 0;
    if (!PickU16(a, 0, usage.c_str(), body_id, out)) return 2;
    silkroad::net::Packet inner;
    if (std::string(verb) == "char") {
        std::string name;
        if (!PickText(a, 1, 0xffff, "character name", usage.c_str(), name, out)) return 2;
        inner = BuildCharLookup(name);
    } else {
        uint8_t flag = 0;
        std::string name;
        if (!PickU8(a, 1, usage.c_str(), flag, out)) return 2;
        if (!PickText(a, 2, 0xffff, "character name", usage.c_str(), name, out)) return 2;
        inner = BuildCharLookupFlagged(flag, name);
    }
    if (inner.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "request does not fit its field widths", 2);
    }
    if (!link.SendToShard(body_id, inner)) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer = WaitFor(link, {want_result, kOpRelayError}, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, verb, want_result);
    if (answer->pkt.opcode == kOpRelayError) return RelayFailed(out, json, verb, answer->pkt);
    PrintRaw(out, json, verb, answer->pkt);
    return 0;
}

int RunSearch(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage =
        "cas search <begin> <end> <category-u8> <finish-type-u8> <shard-u16> <serial-u32> [report-user] [report-char] [target-char]"
        "   (begin and end as 'Y-M-D h:m:s' without zero padding of month and day, e.g. '2026-1-2 03:04:05'; "
        "255 / 255 / 65535 / 0 = any category, finish type, shard, serial)";
    SearchRequest req;
    if (!PickText(a, 0, 0xffff, "begin", usage, req.begin, out)) return 2;
    if (!PickText(a, 1, 0xffff, "end", usage, req.end, out)) return 2;
    if (!PickU8(a, 2, usage, req.category, out)) return 2;
    if (!PickU8(a, 3, usage, req.finish_type, out)) return 2;
    if (!PickU16(a, 4, usage, req.shard_id, out)) return 2;
    if (!PickU32(a, 5, usage, req.serial, out)) return 2;
    if (a.size() > 6 && !PickText(a, 6, kMaxAccountChars, "report user", usage, req.report_user, out)) return 2;
    if (a.size() > 7 && !PickText(a, 7, kMaxNameChars, "report character", usage, req.report_char, out)) return 2;
    if (a.size() > 8 && !PickText(a, 8, kMaxNameChars, "target character", usage, req.target_char, out)) return 2;
    if (a.size() > 9) {
        out << "error: too many arguments\nusage: " << usage << "\n";
        return 2;
    }
    const silkroad::net::Packet pkt = BuildSearch(req);
    if (pkt.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "request does not fit its field widths", 2);
    }
    if (!link.Send(pkt)) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer = WaitFor(link, {kOpSearchResult}, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, "search", kOpSearchResult);
    PrintRaw(out, json, "search", answer->pkt);
    return 0;
}

int RunQuery(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage =
        "cas query <shard-u16> <query-by-u8> <query> <begin> <end>   (query at most 20 bytes; begin and end as "
        "'Y-M-D h:m:s' without zero padding of month and day, e.g. '2026-1-2 03:04:05')";
    uint16_t shard = 0;
    uint8_t query_by = 0;
    std::string query, begin, end;
    if (!PickU16(a, 0, usage, shard, out)) return 2;
    if (!PickU8(a, 1, usage, query_by, out)) return 2;
    if (!PickText(a, 2, kMaxQueryChars, "query", usage, query, out)) return 2;
    if (!PickText(a, 3, 0xffff, "begin", usage, begin, out)) return 2;
    if (!PickText(a, 4, 0xffff, "end", usage, end, out)) return 2;
    const silkroad::net::Packet pkt = BuildSearchQuery(shard, query_by, query, begin, end);
    if (pkt.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "request does not fit its field widths", 2);
    }
    if (!link.Send(pkt)) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer = WaitFor(link, {kOpQuerySearchResult}, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, "query", kOpQuerySearchResult);
    PrintRaw(out, json, "query", answer->pkt);
    return 0;
}

int RunStats(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "cas stats <category-u8: 2 hour, 3 shard, 4 category, 5 GM, 6 GM process> <begin> <end>   (dates as 'Y-M-D h:m:s' without zero padding, e.g. '2026-1-2 03:04:05')";
    uint8_t category = 0;
    std::string begin, end;
    if (!PickU8(a, 0, usage, category, out)) return 2;
    if (!PickText(a, 1, 0xffff, "begin", usage, begin, out)) return 2;
    if (!PickText(a, 2, 0xffff, "end", usage, end, out)) return 2;
    const silkroad::net::Packet pkt = BuildStatistics(category, begin, end);
    if (pkt.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "request does not fit its field widths", 2);
    }
    if (!link.Send(pkt)) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer = WaitFor(link, {kOpStatisticsResult}, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, "stats", kOpStatisticsResult);
    PrintRaw(out, json, "stats", answer->pkt);
    return 0;
}

int RunList(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    if (!link.Send(BuildListRequest())) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer = WaitFor(link, {kOpListResult}, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, "list", kOpListResult);
    PrintRaw(out, json, "list", answer->pkt);
    return 0;
}

int RunChat(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "cas chat <op-u8: 0 invite | 1 close | 2 chat line> <id-u32> [text]   (id: the character id of a 'char-flag 2' answer for op 0, the session id of the 0xb416 answer for 1 and 2)";
    ChatSessionOp op;
    if (!PickU8(a, 0, usage, op.op, out)) return 2;
    if (op.op > 2) {
        out << "error: op must be 0 (invite), 1 (close) or 2 (chat line)\nusage: " << usage << "\n";
        return 2;
    }
    if (!PickU32(a, 1, usage, op.arg, out)) return 2;
    if (op.op == 2) {
        if (!PickText(a, 2, kMaxChatChars, "chat line", usage, op.text, out)) return 2;
    } else if (a.size() > 2) {
        out << "error: op " << unsigned(op.op) << " takes no chat text\nusage: " << usage << "\n";
        return 2;
    }
    const silkroad::net::Packet pkt = BuildChatSessionOp(op);
    if (pkt.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "request does not fit its field widths", 2);
    }
    if (!link.Send(pkt)) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer = WaitFor(link, {kOpChatSessionResult}, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, "chat", kOpChatSessionResult);
    ChatSessionResult res;
    std::string why;
    if (!ParseChatSessionResult(answer->pkt, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb416 answer: ", why), 1);
    }
    const bool failed = res.result == 2;
    if (json) {
        out << "{\"plugin\":\"cas\",\"verb\":\"chat\",\"ok\":" << (failed ? "false" : "true")
            << ",\"operation\":" << unsigned(res.operation) << ",\"result\":" << unsigned(res.result);
        if (res.has_tail) {
            out << ",\"id\":" << res.id1;
            if (res.operation == 0) out << ",\"id2\":" << res.id2;
            if (res.has_text) out << ",\"text\":" << JsonString(res.text);
        }
        out << "}\n";
    } else {
        out << "cas chat: operation " << unsigned(res.operation) << " (" << OperationText(res.operation)
            << ") result " << unsigned(res.result) << (failed ? " (failed)" : " (ok)");
        if (res.has_tail) {
            out << " id " << res.id1;
            if (res.operation == 0) out << " id2 " << res.id2;
            if (res.has_text) out << " text \"" << SafeText(res.text) << "\"";
        }
        out << "\n";
    }
    return failed ? 1 : 0;
}

enum class ActionShape { kNoTail, kFlag, kThreeText, kTwoText };

int RunAction(Link &link, const std::vector<std::string> &args, std::ostream &out, ActionShape shape) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *verb = shape == ActionShape::kThreeText ? "action-3text"
                       : shape == ActionShape::kTwoText ? "action-2text"
                       : shape == ActionShape::kFlag    ? "action-flag"
                                                        : "action";
    std::string usage = "cas ";
    usage += verb;
    size_t strings = 0;
    if (shape == ActionShape::kThreeText) {
        strings = kItemThreeStringShape;
        usage += " <action-u8> <cas-index-u32> <s1> <s2> <s3>   (action value <-> shape is not confirmed)";
    } else if (shape == ActionShape::kTwoText) {
        strings = kItemTwoStringShape;
        usage += " <action-u8> <cas-index-u32> <s1> <s2>   (action value <-> shape is not confirmed)";
    } else if (shape == ActionShape::kFlag) {
        usage += " <action-u8> <cas-index-u32> <flag-u8>   (action value <-> shape is not confirmed)";
    } else {
        usage += " <cas-index-u32>   (sends action 2 with no tail)";
    }
    ItemAction action;
    if (shape == ActionShape::kNoTail) {
        action.action = 2;   // FUN_1000be90 writes the literal 2 (CAS.dll FUN_1000be90)
        if (!PickU32(a, 0, usage.c_str(), action.cas_index, out)) return 2;
    } else {
        if (!PickU8(a, 0, usage.c_str(), action.action, out)) return 2;
        if (!PickU32(a, 1, usage.c_str(), action.cas_index, out)) return 2;
    }
    if (shape == ActionShape::kFlag) {
        action.has_flag = true;
        if (!PickU8(a, 2, usage.c_str(), action.flag, out)) return 2;
    }
    if (strings) {
        if (a.size() != 2 + strings) {
            out << "error: this shape takes exactly " << strings << " strings\nusage: " << usage << "\n";
            return 2;
        }
        for (size_t i = 0; i < strings; ++i) {
            std::string str;
            if (!PickText(a, 2 + i, 0xffff, "string", usage.c_str(), str, out)) return 2;
            action.strings.push_back(str);
        }
    }
    const silkroad::net::Packet pkt = BuildItemAction(action);
    if (pkt.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "request does not fit its field widths", 2);
    }
    if (!SendMassive(link, pkt)) {
        out << (MassiveFrames(pkt).empty() ? "error: request too large to send\n" : "error: the session is closed\n");
        return 1;
    }
    const auto answer = WaitFor(link, {kOpItemUpdate}, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, verb, kOpItemUpdate);
    ItemUpdate up;
    std::string why;
    if (!ParseItemUpdate(answer->pkt, up, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x3415 answer: ", why), 1);
    }
    PrintItemUpdate(out, json, verb, up);
    return up.failed ? 1 : 0;
}

// The handlers capture only this shared state, so a handler still registered after the verb returns
// can never touch a destroyed stack frame (same pattern as WaitFor).
struct EventsState {
    std::ostream *out = nullptr;
    bool json = false;
    size_t events = 0;
    bool active = true;
};

int RunEvents(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "cas events <seconds>   (prints the GM-call events 0x3417 and the item updates 0x3415 that arrive)";
    uint64_t seconds = 0;
    if (!PickU64(a, 0, 86400, usage, seconds, out)) return 2;
    auto st = std::make_shared<EventsState>();
    st->out = &out;
    st->json = json;
    link.On(kOpGmCallEvent, [st](const silkroad::net::Packet &p) {
        if (!st->active) return;
        std::ostream &o = *st->out;
        GmCallEvent ev;
        std::string why;
        ++st->events;
        if (!ParseGmCallEvent(p, ev, why)) {
            o << "cas events: malformed 0x3417 push: " << why << "\n";
            return;
        }
        if (st->json) {
            o << "{\"plugin\":\"cas\",\"verb\":\"events\",\"event\":" << unsigned(ev.event) << ",\"gmcall_id\":"
              << ev.gmcall_id << ",\"text\":" << JsonString(ev.text) << "}\n";
        } else {
            o << "cas events: event " << unsigned(ev.event) << " (" << EventText(ev.event) << ") GMCall["
              << ev.gmcall_id << "]" << (ev.has_text ? " \"" + SafeText(ev.text) + "\"" : "") << "\n";
        }
    });
    link.On(kOpItemUpdate, [st](const silkroad::net::Packet &p) {
        if (!st->active) return;
        ++st->events;
        ItemUpdate up;
        std::string why;
        if (!ParseItemUpdate(p, up, why)) {
            *st->out << "cas events: malformed 0x3415 push: " << why << "\n";
            return;
        }
        PrintItemUpdate(*st->out, st->json, "events", up);
    });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (link.connected() && std::chrono::steady_clock::now() < deadline) link.Pump(50);
    st->active = false;   // the verb is done: late pushes must not write to `out`
    if (!json) out << "cas events: " << st->events << " push(es) in " << seconds << " s\n";
    if (!link.connected()) return Fail(out, json, nullptr, nullptr, "the connection was lost", 1);
    return 0;
}

}  // namespace

void RegisterCasVerbs() {
    RegisterVerb(Make("char", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunRelayVerb(link, args, out, "char", kOpCharLookupResult);
    }));
    RegisterVerb(Make("char-flag", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunRelayVerb(link, args, out, "char-flag", kOpCharLookupFlaggedResult);
    }));
    RegisterVerb(Make("search", false, RunSearch));
    RegisterVerb(Make("query", false, RunQuery));
    RegisterVerb(Make("stats", false, RunStats));
    RegisterVerb(Make("list", false, RunList));
    RegisterVerb(Make("events", false, RunEvents));
    RegisterVerb(Make("chat", true, RunChat));
    RegisterVerb(Make("action", true, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunAction(link, args, out, ActionShape::kNoTail);
    }));
    RegisterVerb(Make("action-flag", true, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunAction(link, args, out, ActionShape::kFlag);
    }));
    RegisterVerb(Make("action-3text", true, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunAction(link, args, out, ActionShape::kThreeText);
    }));
    RegisterVerb(Make("action-2text", true, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunAction(link, args, out, ActionShape::kTwoText);
    }));
}

}  // namespace cas

}  // namespace silkroad::smc