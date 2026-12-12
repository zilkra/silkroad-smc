// security: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in security.cpp.

#include "silkroad/smc/plugins/security.h"
#include "plugins/security_verbs.h"

#include "cli.h"
#include "silkroad/smc/link.h"
#include "text_safe.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc {

namespace security {

namespace {

constexpr int kAnswerTimeoutMs = 10000;

}  // namespace

namespace {

// The shared "one answer" state. The handlers hold a copy of the shared_ptr, so a handler left registered after the
// verb returns can never touch a destroyed object.
struct AnswerState {
    bool got = false;
    silkroad::net::Packet pkt;
};

std::shared_ptr<AnswerState> WaitFor(Link &link, uint16_t opcode, int timeout_ms) {
    auto state = std::make_shared<AnswerState>();
    HandlerScope scope(link);   // Off once the wait is over
    scope.Add(opcode);
    link.On(opcode, [state](const silkroad::net::Packet &p) {
        if (!state->got) {
            state->got = true;
            state->pkt = p;
        }
    });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!state->got && link.connected() && std::chrono::steady_clock::now() < deadline) {
        link.Pump(20);
    }
    return state;
}

// The verb's own arguments without the "--json" flag RunCli appends, so a trailing positional can never swallow it.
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

bool PickU32(const std::vector<std::string> &args, size_t i, const char *usage, uint32_t &out,
             std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(args, i, 0xffffffffu, usage, v, os)) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

// A string argument, bounded by both the u16 length prefix and the peer's column / parameter cap.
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

// A 0x206-byte user record argument: only @<path> to a raw 518-byte file. The record carries the account password
// (+0x84), so an inline hex form is not accepted (it would land in shell history and process listings).
bool PickUserRecord(const std::vector<std::string> &args, size_t i, const char *usage,
                    std::vector<uint8_t> &out, std::ostream &os) {
    if (i >= args.size() || args[i].empty()) {
        os << "usage: " << usage << "\n";
        return false;
    }
    const std::string &arg = args[i];
    out.clear();
    if (arg[0] != '@') {
        os << "error: the user record must be given as @<file> (the record holds the account password)\nusage: "
           << usage << "\n";
        return false;
    }
    std::ifstream in(arg.substr(1), std::ios::binary);
    if (!in) {
        os << "error: cannot open " << arg.substr(1) << "\nusage: " << usage << "\n";
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    if (out.size() != kUserRecordSize) {
        os << "error: " << arg.substr(1) << " is " << out.size() << " byte(s); exactly " << kUserRecordSize
           << " are needed\nusage: " << usage << "\n";
        return false;
    }
    return true;
}

Verb Make(const std::string &name, bool writes,
          std::function<int(Link &, const std::vector<std::string> &, std::ostream &)> run) {
    Verb v;
    v.plugin = "security";
    v.name = name;
    v.writes = writes;
    v.run = std::move(run);
    return v;
}

// The wait ended without the answer: the link closing under it is reported as such, not as a missing answer.
int NoAnswer(Link &link, std::ostream &out, bool json, const char *verb, uint16_t want) {
    if (!link.connected()) return Fail(out, json, "security", verb, "the session is closed", 1);
    return Fail(out, json, "security", verb,
                "no answer (" + OpcodeText(want) + ") within " + std::to_string(kAnswerTimeoutMs / 1000) + " s", 1);
}

int SendFailed(std::ostream &out, const silkroad::net::Packet &req) {
    if (req.opcode == 0) {
        out << "error: request does not fit its field widths\n";
        return 2;
    }
    out << "error: the session is closed\n";
    return 1;
}

// A description-page change: send, wait for the 0xb30x answer, report it. The console's handler body for these seven
// opcodes was never decompiled (&LAB_10001ae0), so the bytes are shown as they arrive; the GlobalManager answers
// {01} / {02 00}, which is what the summary line decodes.
int RunDescriptionVerb(Link &link, const std::vector<std::string> &args, std::ostream &out, const char *verb,
                       uint16_t answer_opcode, const silkroad::net::Packet &req) {
    const bool json = HasFlag(args, "--json");
    if (req.opcode == 0) return SendFailed(out, req);
    if (!link.Send(req)) return SendFailed(out, req);
    const auto answer = WaitFor(link, answer_opcode, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, verb, answer_opcode);
    RawResult result;
    std::string why;
    bool parsed = false;
    switch (answer_opcode) {
        case kOpAddDescriptionResult: parsed = ParseAddDescriptionResult(answer->pkt, result, why); break;
        case kOpDeleteDescriptionResult: parsed = ParseDeleteDescriptionResult(answer->pkt, result, why); break;
        case kOpAssignDescriptionResult: parsed = ParseAssignDescriptionResult(answer->pkt, result, why); break;
        case kOpUnassignDescriptionResult: parsed = ParseUnassignDescriptionResult(answer->pkt, result, why); break;
        case kOpEditDescriptionResult: parsed = ParseEditDescriptionResult(answer->pkt, result, why); break;
        default: break;
    }
    if (!parsed) result.body = answer->pkt.body;
    bool ok = false;
    bool interpreted = false;
    uint8_t error_code = 0;
    if (parsed && !result.body.empty() && result.body[0] == 1) {
        interpreted = true;
        ok = true;
    } else if (parsed && !result.body.empty() && result.body[0] == kResultFailure) {
        interpreted = true;
        if (result.body.size() > 1) error_code = result.body[1];
    }
    if (json) {
        out << "{\"plugin\":\"security\",\"verb\":\"" << verb << "\",\"ok\":" << (ok ? "true" : "false")
            << ",\"opcode\":\"" << OpcodeText(answer->pkt.opcode) << "\",\"bytes\":" << result.body.size()
            << ",\"body\":\"" << Hex(result.body) << "\"";
        if (!ok && interpreted) out << ",\"error_code\":" << unsigned(error_code);
        if (!interpreted) out << ",\"error\":\"unrecognised answer\"";
        out << "}\n";
    } else {
        out << "security " << verb << ": " << result.body.size() << " byte(s) from "
            << OpcodeText(answer->pkt.opcode) << " [" << Hex(result.body) << "]";
        if (interpreted) out << (ok ? " ok" : " failed, error code " + std::to_string(error_code));
        else out << " unrecognised answer";
        out << "\n";
    }
    return ok ? 0 : 1;
}

// A user-page change: send, wait for the 0xb401/0xb402/0xb403 answer, decode result + error code.
using AccountParser = bool (*)(const silkroad::net::Packet &, AccountResult &, std::string &);

int RunAccountVerb(Link &link, const std::vector<std::string> &args, std::ostream &out, const char *verb,
                   uint16_t answer_opcode, AccountParser parse, const silkroad::net::Packet &req) {
    const bool json = HasFlag(args, "--json");
    if (req.opcode == 0) return SendFailed(out, req);
    if (!link.Send(req)) return SendFailed(out, req);
    const auto answer = WaitFor(link, answer_opcode, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, verb, answer_opcode);
    AccountResult result;
    std::string why;
    if (!parse(answer->pkt, result, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed ", OpcodeText(answer_opcode), " answer: ", why), 1);
    }
    const bool failed = result.failed();
    if (json) {
        out << "{\"plugin\":\"security\",\"verb\":\"" << verb << "\",\"ok\":" << (failed ? "false" : "true")
            << ",\"result\":" << unsigned(result.result);
        if (failed) out << ",\"error_code\":" << unsigned(result.error_code);
        out << "}\n";
    } else {
        out << "security " << verb << ": result " << unsigned(result.result)
            << (failed ? " (failed, error code " + std::to_string(result.error_code) + ")" : " (ok)") << "\n";
    }
    return failed ? 1 : 0;
}

// `security query <statement>`: 0x7400 -> 0xb400.
int RunQuery(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "security query <query statement>   (the _QueryUser pattern, at most 128 bytes)";
    std::string query;
    if (!PickText(a, 0, kMaxQueryText, "query statement", usage, query, out)) return 2;
    if (a.size() > 1) {
        out << "error: one query statement argument\nusage: " << usage << "\n";
        return 2;
    }
    const silkroad::net::Packet req = BuildQueryUsers(query);
    if (req.opcode == 0) return SendFailed(out, req);
    if (!link.Send(req)) return SendFailed(out, req);
    const auto answer = WaitFor(link, kOpUserList, kAnswerTimeoutMs);
    if (!answer->got) return NoAnswer(link, out, json, "query", kOpUserList);
    UserListResult result;
    std::string why;
    if (!ParseUserList(answer->pkt, result, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb400 answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"security\",\"verb\":\"query\",\"ok\":" << (result.refused() ? "false" : "true")
            << ",\"result\":" << unsigned(result.result);
        if (result.refused()) out << ",\"error_code\":" << unsigned(result.error_code);
        out << ",\"users\":[";
        for (size_t i = 0; i < result.records.size(); ++i) {
            const UserRecord &r = result.records[i];
            if (i) out << ",";
            out << "{\"id\":" << UserRecordId(r)
                << ",\"user_id\":" << JsonString(UserRecordText(r, kRecordUserId, 128))
                << ",\"name\":" << JsonString(UserRecordText(r, kRecordName, 16))
                << ",\"organization\":" << JsonString(UserRecordText(r, kRecordOrg, 128))
                << ",\"role\":" << JsonString(UserRecordText(r, kRecordRole, 128))
                << ",\"security_primary\":" << unsigned(r.raw[kRecordSecPrimary])
                << ",\"security_content\":" << unsigned(r.raw[kRecordSecContent])
                << ",\"ip\":" << JsonString(UserRecordText(r, kRecordIp, 16)) << "}";
        }
        out << "]}\n";
    } else if (result.refused()) {
        out << "security query: refused, error code " << unsigned(result.error_code) << "\n";
    } else {
        out << "security query: " << result.records.size() << " user(s)\n";
        for (const UserRecord &r : result.records) {
            out << "  id " << UserRecordId(r)
                << " user \"" << SafeText(UserRecordText(r, kRecordUserId, 128)) << "\""
                << " name \"" << SafeText(UserRecordText(r, kRecordName, 16)) << "\""
                << " org \"" << SafeText(UserRecordText(r, kRecordOrg, 128)) << "\""
                << " role \"" << SafeText(UserRecordText(r, kRecordRole, 128)) << "\""
                << " security " << unsigned(r.raw[kRecordSecPrimary]) << "/"
                << unsigned(r.raw[kRecordSecContent])
                << " ip \"" << SafeText(UserRecordText(r, kRecordIp, 16)) << "\"\n";
        }
    }
    return result.refused() ? 1 : 0;
}

int RunAddDesc(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const char *usage =
        "security add-desc <name> <description>   (name <= 64 bytes, description <= 256 bytes)";
    std::string name, description;
    if (!PickText(a, 0, kMaxDescriptionName, "name", usage, name, out)) return 2;
    if (!PickText(a, 1, kMaxDescriptionText, "description", usage, description, out)) return 2;
    if (a.size() > 2) {
        out << "error: two arguments\nusage: " << usage << "\n";
        return 2;
    }
    return RunDescriptionVerb(link, args, out, "add-desc", kOpAddDescriptionResult,
                              BuildAddDescription(name, description));
}

int RunDelDesc(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const char *usage = "security del-desc <description-id>";
    uint32_t id = 0;
    if (!PickU32(a, 0, usage, id, out)) return 2;
    if (a.size() > 1) {
        out << "error: one argument\nusage: " << usage << "\n";
        return 2;
    }
    return RunDescriptionVerb(link, args, out, "del-desc", kOpDeleteDescriptionResult, BuildDeleteDescription(id));
}

int RunAssignDesc(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const char *usage = "security assign-desc <group-id 0-255> <description-id>";
    uint8_t group = 0;
    uint32_t id = 0;
    if (!PickU8(a, 0, usage, group, out)) return 2;
    if (!PickU32(a, 1, usage, id, out)) return 2;
    if (a.size() > 2) {
        out << "error: two arguments\nusage: " << usage << "\n";
        return 2;
    }
    return RunDescriptionVerb(link, args, out, "assign-desc", kOpAssignDescriptionResult,
                              BuildAssignDescription(group, id));
}

int RunUnassignDesc(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const char *usage = "security unassign-desc <group-id 0-255> <description-id>";
    uint8_t group = 0;
    uint32_t id = 0;
    if (!PickU8(a, 0, usage, group, out)) return 2;
    if (!PickU32(a, 1, usage, id, out)) return 2;
    if (a.size() > 2) {
        out << "error: two arguments\nusage: " << usage << "\n";
        return 2;
    }
    return RunDescriptionVerb(link, args, out, "unassign-desc", kOpUnassignDescriptionResult,
                              BuildUnassignDescription(group, id));
}

int RunEditDesc(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const char *usage = "security edit-desc <description-id> <description>   (description <= 256 bytes)";
    uint32_t id = 0;
    std::string description;
    if (!PickU32(a, 0, usage, id, out)) return 2;
    if (!PickText(a, 1, kMaxDescriptionText, "description", usage, description, out)) return 2;
    if (a.size() > 2) {
        out << "error: two arguments\nusage: " << usage << "\n";
        return 2;
    }
    return RunDescriptionVerb(link, args, out, "edit-desc", kOpEditDescriptionResult,
                              BuildEditDescription(id, description));
}

int RunAddUser(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const char *usage =
        "security add-user @<file>   (file = the raw 518-byte CUserPropertyDlg record)";
    std::vector<uint8_t> record;
    if (!PickUserRecord(a, 0, usage, record, out)) return 2;
    if (a.size() > 1) {
        out << "error: one argument\nusage: " << usage << "\n";
        return 2;
    }
    return RunAccountVerb(link, args, out, "add-user", kOpAddUserResult, &ParseAddUserResult, BuildAddUser(record));
}

int RunDelUser(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const char *usage = "security del-user <user-id>   (the record's u32 at +0, \"Serial\")";
    uint32_t id = 0;
    if (!PickU32(a, 0, usage, id, out)) return 2;
    if (a.size() > 1) {
        out << "error: one argument\nusage: " << usage << "\n";
        return 2;
    }
    return RunAccountVerb(link, args, out, "del-user", kOpDeleteUserResult, &ParseDeleteUserResult,
                          BuildDeleteUser(id));
}

int RunChangeUser(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const char *usage =
        "security change-user @<file>   (the raw 518-byte record file; password change and security-group change share 0x7403; the record decides)";
    std::vector<uint8_t> record;
    if (!PickUserRecord(a, 0, usage, record, out)) return 2;
    if (a.size() > 1) {
        out << "error: one argument\nusage: " << usage << "\n";
        return 2;
    }
    return RunAccountVerb(link, args, out, "change-user", kOpChangeUserResult, &ParseChangeUserResult,
                          BuildChangeUser(record));
}

}  // namespace

void RegisterSecurityVerbs() {
    RegisterVerb(Make("query", false, RunQuery));
    RegisterVerb(Make("add-desc", true, RunAddDesc));
    RegisterVerb(Make("del-desc", true, RunDelDesc));
    RegisterVerb(Make("assign-desc", true, RunAssignDesc));
    RegisterVerb(Make("unassign-desc", true, RunUnassignDesc));
    RegisterVerb(Make("edit-desc", true, RunEditDesc));
    RegisterVerb(Make("add-user", true, RunAddUser));
    RegisterVerb(Make("del-user", true, RunDelUser));
    RegisterVerb(Make("change-user", true, RunChangeUser));
}

}  // namespace security

}  // namespace silkroad::smc