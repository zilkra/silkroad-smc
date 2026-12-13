// sr_user_punishment: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_user_punishment.cpp.

#include "silkroad/smc/plugins/sr_user_punishment.h"
#include "plugins/sr_user_punishment_verbs.h"

#include "cli.h"
#include "silkroad/smc/link.h"
#include "text_safe.h"

#include <algorithm>
#include <chrono>
#include <array>
#include <ctime>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <ostream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc::sr_user_punishment {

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

// A 16-byte date block, given as 32 hex digits (the export only copies the picker structure, so the
// bytes are unconfirmed and are passed through verbatim).
bool PickDate16(const std::vector<std::string> &args, size_t i, const std::string &usage,
                std::array<uint8_t, 16> &out, std::ostream &os) {
    if (i >= args.size()) {
        os << "usage: " << usage << "\n";
        return false;
    }
    const std::string &s = args[i];
    if (s.size() != 32) {
        os << "error: a date field is 16 bytes written as 32 hex digits (got " << s.size()
           << ")\nusage: " << usage << "\n";
        return false;
    }
    for (size_t k = 0; k < 16; ++k) {
        auto nibble = [](char c, int &v) {
            if (c >= '0' && c <= '9') { v = c - '0'; return true; }
            if (c >= 'a' && c <= 'f') { v = c - 'a' + 10; return true; }
            if (c >= 'A' && c <= 'F') { v = c - 'A' + 10; return true; }
            return false;
        };
        int hi = 0, lo = 0;
        if (!nibble(s[k * 2], hi) || !nibble(s[k * 2 + 1], lo)) {
            os << "error: '" << s << "' is not hexadecimal\nusage: " << usage << "\n";
            return false;
        }
        out[k] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// ---- one exchange -------------------------------------------------------------------------------

enum class ExchangeResult { Got, NoAnswer, Closed };

ExchangeResult Exchange(Link &link, const silkroad::net::Packet &req, uint16_t want, bool massive, silkroad::net::Packet &answer) {
    bool got = false;
    HandlerScope scope(link);   // the handler below captures this frame
    scope.Add(want);
    link.On(want, [&](const silkroad::net::Packet &p) {
        if (got) return;
        answer = p;
        got = true;
    });
    if (massive) {
        const std::vector<silkroad::net::Packet> frames = MassiveFrames(req);
        if (frames.empty()) return ExchangeResult::Closed;
        for (const silkroad::net::Packet &f : frames) {
            if (!link.Send(f)) return ExchangeResult::Closed;
        }
    } else if (!link.Send(req)) {
        return ExchangeResult::Closed;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kAnswerTimeoutMs);
    while (!got && std::chrono::steady_clock::now() < deadline) {
        if (!link.Pump(50) && !link.connected()) return ExchangeResult::Closed;
    }
    return got ? ExchangeResult::Got : ExchangeResult::NoAnswer;
}

bool ExplainFailure(ExchangeResult r, uint16_t want, bool json, const char *verb, std::ostream &out) {
    switch (r) {
    case ExchangeResult::Got:
        return false;
    case ExchangeResult::Closed:
        Fail(out, json, "sr-user-punishment", verb, "the session is closed", 1);
        return true;
    case ExchangeResult::NoAnswer:
        Fail(out, json, "sr-user-punishment", verb,
             Cat("no answer (", OpcodeText(want), ") within ", kAnswerTimeoutMs / 1000, " s"), 1);
        return true;
    }
    return true;
}

std::string Date16Text(const std::array<uint8_t, 16> &d) {
    auto w = [&](size_t i) { return static_cast<unsigned>(d[2 * i] | (d[2 * i + 1] << 8)); };
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u", w(0), w(1), w(2), w(3), w(4), w(5));
    return buf;
}

// kind: 1 = search by user id, 2 = blocked users, 3 = users whose block expired.
int RunUserList(Link &link, const std::vector<std::string> &args, std::ostream &out, uint8_t kind) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *verb = kind == kUserListSearch ? "list" : (kind == kUserListBlocked ? "blocked" : "expired");
    const std::string usage = kind == kUserListSearch
        ? "sr-user-punishment list <user-id>   (searches the user list; at most 128 bytes)"
        : std::string("sr-user-punishment ") + verb + "   (no argument)";
    std::string query;
    if (kind == kUserListSearch) {
        if (!PickText(a, 0, usage, query, out)) return 2;
        if (query.empty()) {
            out << "error: pleaze type query string\n";
            return 1;
        }
        if (query.size() > kMaxUserIdBytes) {
            out << "error: user id is under 128 bytes\n";
            return 1;
        }
    } else if (!a.empty()) {
        out << "error: this verb takes no argument\nusage: " << usage << "\n";
        return 2;
    }
    const silkroad::net::Packet req = BuildUserListQuery(kind, query);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "the query does not fit its u16 length prefix", 2);
    }
    silkroad::net::Packet answer;
    const ExchangeResult r = Exchange(link, req, kOpUserListPage, false, answer);
    if (ExplainFailure(r, kOpUserListPage, json, verb, out)) return 1;
    PunishmentUserListResult res;
    std::string why;
    if (!ParseUserListPage(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb406 answer: ", why), 1);
    }
    if (json) {
        out << UserListJson(res) << "\n";
    } else {
        out << res.rows.size() << " user(s)\n";
        // The console shows a non-zero block type as "expired" after the expired query and as "blocked" otherwise.
        const char *state = kind == kUserListExpired ? "expired" : "blocked";
        for (const UserListRow &row : res.rows) {
            out << "  " << SafeText(row.user_id) << '\t' << (row.block_state == 0 ? "normal" : state) << '\n';
        }
    }
    return 0;
}

int RunPunishments(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string usage = "sr-user-punishment punishments <user-id>";
    std::string user_id;
    if (!PickText(a, 0, usage, user_id, out)) return 2;
    if (user_id.empty()) {
        out << "error: please type user id\n";
        return 1;
    }
    if (user_id.size() > kMaxUserIdBytes) {
        out << "error: user id is under 128 bytes\n";
        return 1;
    }
    const silkroad::net::Packet req = BuildPunishmentQuery(user_id);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "the user id does not fit its u16 length prefix", 2);
    }
    silkroad::net::Packet answer;
    const ExchangeResult r = Exchange(link, req, kOpPunishmentList, false, answer);
    if (ExplainFailure(r, kOpPunishmentList, json, "punishments", out)) return 1;
    PunishmentListResult res;
    std::string why;
    if (!ParsePunishmentList(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb407 answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-user-punishment\",\"verb\":\"punishments\",\"opcode\":\"0xb407\",\"result\":"
            << static_cast<unsigned>(res.result) << ",\"userJid\":" << res.user_jid << ",\"found\":"
            << (res.user_found() ? "true" : "false") << ",\"text\":[";
        for (size_t i = 0; i < res.text.size(); ++i) {
            if (i) out << ',';
            out << JsonString(res.text[i]);
        }
        out << "],\"records\":[";
        for (size_t i = 0; i < res.records.size(); ++i) {
            if (i) out << ',';
            const PunishmentRecord &rec = res.records[i];
            out << "{\"status\":" << static_cast<unsigned>(rec.status) << ",\"serial\":" << rec.serial_no
                << ",\"userJid\":" << rec.user_jid << ",\"type\":" << static_cast<unsigned>(rec.block_type)
                << ",\"executor\":" << JsonString(rec.executor) << ",\"shard\":" << rec.shard_id
                << ",\"charName\":" << JsonString(rec.char_name) << ",\"charInfo\":" << JsonString(rec.char_info)
                << ",\"posInfo\":" << JsonString(rec.pos_info) << ",\"guide\":" << JsonString(rec.guide)
                << ",\"description\":" << JsonString(rec.description) << ",\"dates\":[";
            for (size_t d = 0; d < rec.dates.size(); ++d) {
                if (d) out << ',';
                out << '"' << Date16Text(rec.dates[d]) << '"';
            }
            out << "],\"raw\":\"" << Hex(rec.raw) << "\"}";
        }
        out << "]}\n";
    } else if (!res.parsed()) {
        out << "query punishment failed.. (result " << static_cast<unsigned>(res.result) << ")\n";
    } else if (!res.user_found()) {
        out << "cannot find user\n";
    } else {
        out << "user " << res.user_jid << ": " << res.records.size() << " punishment(s)\n";
        for (const auto &t : res.text) {
            if (!t.empty()) out << "  " << SafeText(t) << "\n";
        }
        for (size_t i = 0; i < res.records.size(); ++i) {
            const PunishmentRecord &rec = res.records[i];
            out << "  record " << i << ": serial " << rec.serial_no << " type " << static_cast<unsigned>(rec.block_type)
                << " shard " << rec.shard_id << " " << PunishmentStatusText(rec.status) << " begin "
                << Date16Text(rec.dates[1]) << " end " << Date16Text(rec.dates[2]) << "\n";
        }
    }
    return 0;
}

int RunPunishmentChange(Link &link, const std::vector<std::string> &args, std::ostream &out, uint8_t job) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string verb = job == 0 ? "register" : "update";
    const std::string usage =
        "sr-user-punishment " + verb +
        " <serial-no-u32> <user-jid-u32> <block-type-u8> <template> <shard-id-u16> <text1> <text2> <text3>"
        " <text4> <text5> <date1-hex32> <date2-hex32> <date3-hex32> <date4-hex32>";
    PunishmentChange c;
    c.job = job;
    if (!PickU32(a, 0, usage, c.serial_no, out)) return 2;
    if (!PickU32(a, 1, usage, c.user_jid, out)) return 2;
    if (!PickU8(a, 2, usage, c.block_type, out)) return 2;
    if (!PickText(a, 3, usage, c.template_text, out)) return 2;
    if (!PickU16(a, 4, usage, c.shard_id, out)) return 2;
    if (!PickText(a, 5, usage, c.text1, out)) return 2;
    if (!PickText(a, 6, usage, c.text2, out)) return 2;
    if (!PickText(a, 7, usage, c.text3, out)) return 2;
    if (!PickText(a, 8, usage, c.text4, out)) return 2;
    if (!PickText(a, 9, usage, c.text5, out)) return 2;
    for (size_t i = 0; i < 4; ++i) {
        if (!PickDate16(a, 10 + i, usage, c.dates[i], out)) return 2;
    }
    // The retail pre-checks the two sites enforce before anything reaches the wire.
    if (c.user_jid == 0) {
        out << "error: user jid is 0\n";
        return 2;
    }
    if (job == 0 && c.serial_no != 0) {
        out << "error: SerialNo is not 0\n";
        return 2;
    }
    if (job == 1 && c.serial_no == 0) {
        out << "error: SerialNo is 0\n";
        return 2;
    }
    if (c.block_type == 0) {   // the block-type byte, not the template string
        out << "error: please select punishment type\n";
        return 2;
    }
    if (c.shard_id == 0) {
        out << "error: please select shard\n";
        return 2;
    }
    const silkroad::net::Packet req = BuildPunishmentChange(c);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "a string does not fit its u16 length prefix", 2);
    }
    silkroad::net::Packet answer;
    const ExchangeResult r = Exchange(link, req, kOpPunishmentResult, true, answer);
    if (ExplainFailure(r, kOpPunishmentResult, json, verb.c_str(), out)) return 1;
    PunishmentResult res;
    std::string why;
    if (!ParsePunishmentResult(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb408 answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"sr-user-punishment\",\"verb\":\"" << verb << "\",\"opcode\":\"0xb408\",\"a\":"
            << static_cast<unsigned>(res.a) << ",\"b\":" << static_cast<unsigned>(res.b) << ",\"reason\":"
            << static_cast<unsigned>(res.reason) << ",\"ok\":" << ((res.registered() || res.updated()) ? "true" : "false")
            << "}\n";
    } else if (res.registered()) {
        out << "successfully punishment registered\n";
    } else if (res.updated()) {
        out << "successfully punishment updated\n";
    } else {
        // The client prints the job name and the reason name; the reason byte is the server's code.
        out << "punishment job[" << (job == 0 ? "register" : "update") << "] is failed : "
            << PunishmentReasonText(res.reason) << " (reason " << static_cast<unsigned>(res.reason) << ")\n";
    }
    return (res.registered() || res.updated()) ? 0 : 1;
}

// lift <user-id> <serial-no>: reads the user's punishments, takes the record with that serial and sends it back
// as an update (job 1) whose block end time is now. There is no separate lift message (see BuildLiftChange).
int RunPunishmentLift(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const std::string usage = "sr-user-punishment lift <user-id> <serial-no-u32>   (writes; needs --yes)";
    std::string user_id;
    uint32_t serial = 0;
    if (!PickText(a, 0, usage, user_id, out)) return 2;
    if (!PickU32(a, 1, usage, serial, out)) return 2;
    if (user_id.empty() || user_id.size() > kMaxUserIdBytes || serial == 0) {
        out << "error: need a user id (1..128 bytes) and a non-zero serial number\n";
        return 1;
    }
    const silkroad::net::Packet query = BuildPunishmentQuery(user_id);
    if (query.opcode == 0) return Fail(out, json, nullptr, nullptr, "the user id does not fit its u16 length prefix", 2);
    silkroad::net::Packet listed;
    if (ExplainFailure(Exchange(link, query, kOpPunishmentList, false, listed), kOpPunishmentList, json, "lift", out)) return 1;
    PunishmentListResult list;
    std::string why;
    if (!ParsePunishmentList(listed, list, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb407 answer: ", why), 1);
    }
    if (!list.user_found()) {
        out << "cannot find user\n";
        return 1;
    }
    const PunishmentRecord *found = nullptr;
    for (const PunishmentRecord &rec : list.records) {
        if (rec.serial_no == serial) found = &rec;
    }
    if (!found) {
        out << "error: the user has no punishment with serial " << serial << "\n";
        return 1;
    }
    if (found->status != 0 && found->status != 2) {
        out << "error: punishment " << serial << " is " << PunishmentStatusText(found->status) << ", nothing to lift\n";
        return 1;
    }
    const std::time_t t = std::time(nullptr);
    std::tm lt{};
#ifdef _WIN32
    localtime_s(&lt, &t);
#else
    localtime_r(&t, &lt);
#endif
    const std::array<uint8_t, 16> now = MakeDate16(static_cast<uint16_t>(lt.tm_year + 1900), static_cast<uint16_t>(lt.tm_mon + 1),
                                                   static_cast<uint16_t>(lt.tm_mday), static_cast<uint16_t>(lt.tm_hour),
                                                   static_cast<uint16_t>(lt.tm_min), static_cast<uint16_t>(lt.tm_sec));
    const silkroad::net::Packet req = BuildPunishmentChange(BuildLiftChange(*found, now));
    if (req.opcode == 0) return Fail(out, json, nullptr, nullptr, "a string does not fit its u16 length prefix", 2);
    silkroad::net::Packet answer;
    if (ExplainFailure(Exchange(link, req, kOpPunishmentResult, true, answer), kOpPunishmentResult, json, "lift", out)) return 1;
    PunishmentResult res;
    if (!ParsePunishmentResult(answer, res, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb408 answer: ", why), 1);
    }
    const bool ok = res.updated();
    if (json) {
        out << "{\"plugin\":\"sr-user-punishment\",\"verb\":\"lift\",\"opcode\":\"0xb408\",\"a\":" << static_cast<unsigned>(res.a)
            << ",\"b\":" << static_cast<unsigned>(res.b) << ",\"reason\":" << static_cast<unsigned>(res.reason)
            << ",\"ok\":" << (ok ? "true" : "false") << "}\n";
    } else if (ok) {
        out << "punishment " << serial << " lifted (block end time set to now)\n";
    } else {
        out << "punishment job[update] is failed : " << PunishmentReasonText(res.reason) << " (reason "
            << static_cast<unsigned>(res.reason) << ")\n";
    }
    return ok ? 0 : 1;
}

Verb Make(const std::string &name, bool writes,
          std::function<int(Link &, const std::vector<std::string> &, std::ostream &)> run) {
    Verb v;
    v.plugin = "sr-user-punishment";
    v.name = name;
    v.writes = writes;
    v.run = std::move(run);
    return v;
}

}  // namespace

std::string UserListJson(const PunishmentUserListResult &res) {
    std::ostringstream out;
    out << "{\"plugin\":\"sr-user-punishment\",\"verb\":\"list\",\"opcode\":\"0xb406\",\"status\":"
        << static_cast<unsigned>(res.status) << ",\"rows\":[";
    for (size_t i = 0; i < res.rows.size(); ++i) {
        if (i) out << ',';
        out << "{\"user\":" << JsonString(res.rows[i].user_id) << ",\"block\":"
            << static_cast<unsigned>(res.rows[i].block_state) << ",\"raw\":\"" << Hex(res.rows[i].raw) << "\"}";
    }
    out << "]}";
    return out.str();
}

void RegisterSrUserPunishmentVerbs() {
    RegisterVerb(Make("list", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunUserList(link, args, out, kUserListSearch);
    }));
    RegisterVerb(Make("blocked", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunUserList(link, args, out, kUserListBlocked);
    }));
    RegisterVerb(Make("expired", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunUserList(link, args, out, kUserListExpired);
    }));
    RegisterVerb(Make("punishments", false, RunPunishments));
    RegisterVerb(Make("register", true, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunPunishmentChange(link, args, out, 0);
    }));
    RegisterVerb(Make("lift", true, RunPunishmentLift));
    RegisterVerb(Make("update", true, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunPunishmentChange(link, args, out, 1);
    }));
}

}  // namespace silkroad::smc::sr_user_punishment