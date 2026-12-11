// sr_user_edit: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_user_edit.cpp.

#include "smc/plugins/sr_user_edit.h"
#include "smc/plugins/sr_user_edit_verbs.h"

#include "smc/cli.h"
#include "smc/link.h"
#include "smc/text_safe.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace smc::sr_user_edit {

namespace {

constexpr int kAnswerTimeoutMs = 10000;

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

// ---- argument parsing ---------------------------------------------------------------------------

std::vector<std::string> Positional(const std::vector<std::string> &args) {
    std::vector<std::string> out;
    for (const std::string &a : args) {
        if (a != "--json") out.push_back(a);
    }
    return out;
}

bool ParseUnsigned(const std::string &s, unsigned long long max, unsigned long long &out) {
    if (s.empty()) return false;
    unsigned long long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const unsigned long long d = static_cast<unsigned long long>(c - '0');
        if (d > max || v > (max - d) / 10) return false;   // v*10+d would pass max (or wrap)
        v = v * 10 + d;
    }
    out = v;
    return true;
}

int HexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// A compact hex byte string ("07 40" or "0740"); spaces and tabs are skipped.
bool ParseHex(const std::string &s, std::vector<uint8_t> &out) {
    out.clear();
    int high = -1;
    for (char ch : s) {
        if (ch == ' ' || ch == '\t') continue;
        const int d = HexDigit(ch);
        if (d < 0) return false;
        if (high < 0) {
            high = d;
        } else {
            out.push_back(static_cast<uint8_t>((high << 4) | d));
            high = -1;
        }
    }
    return high < 0;
}

bool PickHex(const std::vector<std::string> &a, size_t i, const char *usage, std::vector<uint8_t> &out,
             std::ostream &os) {
    if (i >= a.size() || !ParseHex(a[i], out)) {
        os << "usage: " << usage << "\n";
        return false;
    }
    return true;
}

bool PickU64(const std::vector<std::string> &a, size_t i, unsigned long long max, const char *usage,
             uint64_t &out, std::ostream &os) {
    unsigned long long v = 0;
    if (i >= a.size() || !ParseUnsigned(a[i], max, v)) {
        os << "usage: " << usage << "\n";
        return false;
    }
    out = static_cast<uint64_t>(v);
    return true;
}

bool PickU8(const std::vector<std::string> &a, size_t i, const char *usage, uint8_t &out,
            std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(a, i, 0xff, usage, v, os)) return false;
    out = static_cast<uint8_t>(v);
    return true;
}

bool PickU16(const std::vector<std::string> &a, size_t i, const char *usage, uint16_t &out,
             std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(a, i, 0xffff, usage, v, os)) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool PickU32(const std::vector<std::string> &a, size_t i, const char *usage, uint32_t &out,
             std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(a, i, 0xffffffffu, usage, v, os)) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

bool PickText(const std::vector<std::string> &a, size_t i, size_t max, const char *what,
              const char *usage, std::string &out, std::ostream &os) {
    if (i >= a.size()) {
        os << "usage: " << usage << "\n";
        return false;
    }
    if (a[i].size() > max) {
        os << "error: " << what << " must be under " << max << " bytes\nusage: " << usage << "\n";
        return false;
    }
    out = a[i];
    return true;
}

// Hex bytes -> typed tail parts, one Part::Byte per byte.
std::vector<Part> BytesToParts(const std::vector<uint8_t> &bytes) {
    std::vector<Part> parts;
    for (uint8_t b : bytes) parts.push_back(BytePart(b));
    return parts;
}

// ---- answers ------------------------------------------------------------------------------------

struct Answer {
    bool got = false;
    silkroad::net::Packet pkt;
};

std::shared_ptr<Answer> WaitFor(Link &link, const std::vector<uint16_t> &ops, int timeout_ms) {
    auto state = std::make_shared<Answer>();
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

int PrintEditAnswer(const silkroad::net::Packet &pkt, bool json, std::ostream &out) {
    if (pkt.opcode == kOpRelayError) {
        RelayError f;
        std::string why;
        if (!ParseRelayError(pkt, f, why)) {
            return Fail(out, json, nullptr, nullptr, Cat("malformed relay failure: ", why), 1);
        }
        return Fail(out, json, nullptr, nullptr,
                    Cat("the GlobalManager could not relay ", OpcodeText(f.opcode), " to body ", f.body_id), 1);
    }
    if (pkt.opcode == kOpEditResult) {
        EditResult r;
        std::string why;
        if (!ParseEditResult(pkt, r, why)) {
            return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8007 body: ", why), 1);
        }
        // CAPTURE_GATED: the handler is unresolved, so the body is reported verbatim.
        if (json) {
            out << "{\"opcode\":\"0x8007\",\"ok\":true,\"bytes\":" << r.body.size() << ",\"body\":\""
                << Hex(r.body) << "\"}\n";
        } else {
            out << "0x8007 answer: " << r.body.size() << " byte(s)";
            if (!r.body.empty()) out << ": " << Hex(r.body);
            out << "\n";
        }
        return 0;
    }
    if (pkt.opcode == kOpAccountResult) {
        AccountResult r;
        std::string why;
        if (!ParseAccountResult(pkt, r, why)) {
            return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb411 body: ", why), 1);
        }
        if (json) {
            out << "{\"opcode\":\"0xb411\",\"ok\":true,\"bytes\":" << r.body.size() << ",\"body\":\""
                << Hex(r.body) << "\"}\n";
        } else {
            out << "0xb411 answer: " << r.body.size() << " byte(s)";
            if (!r.body.empty()) out << ": " << Hex(r.body);
            out << "\n";
        }
        return 0;
    }
    out << "answer " << OpcodeText(pkt.opcode) << ": " << Hex(pkt.body) << "\n";
    return 0;
}

// Sends one relayed 0x4007 edit and prints its answer.
int RunRelayed(Link &link, const std::vector<std::string> &args, std::ostream &out, uint16_t body_id,
               const silkroad::net::Packet &inner) {
    const bool json = HasFlag(args, "--json");
    if (inner.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "the request does not fit its field widths", 1);
    }
    if (!link.SendToShard(body_id, inner)) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer = WaitFor(link, {kOpEditResult, kOpRelayError}, kAnswerTimeoutMs);
    if (!answer->got) {
        if (!link.connected()) return Fail(out, json, "sr-user-edit", nullptr, "the session is closed", 1);
        return Fail(out, json, "sr-user-edit", nullptr, Cat("no answer (0x8007) within ", kAnswerTimeoutMs / 1000, " s"), 1);
    }
    return PrintEditAnswer(answer->pkt, json, out);
}

Verb Make(const std::string &name, bool writes,
          std::function<int(Link &, const std::vector<std::string> &, std::ostream &)> run) {
    Verb v;
    v.plugin = "sr-user-edit";
    v.name = name;
    v.writes = writes;
    v.run = std::move(run);
    return v;
}

}  // namespace

// ---- verbs --------------------------------------------------------------------------------------

void RegisterSrUserEditVerbs() {
    // 0x7411 goes straight to the division manager (no body id, no relay).
    RegisterVerb(Make("account", false, [](Link &link, const std::vector<std::string> &args,
                                           std::ostream &out) {
        const bool json = HasFlag(args, "--json");
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit account <user-name>";
        std::string user;
        if (!PickText(a, 0, kMaxUserNameBytes, "user name", usage, user, out)) return 2;
        if (!link.Send(BuildAccountLookup(user))) {
            return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
        }
        const auto answer = WaitFor(link, {kOpAccountResult, kOpRelayError}, kAnswerTimeoutMs);
        if (!answer->got) {
            if (!link.connected()) return Fail(out, json, "sr-user-edit", nullptr, "the session is closed", 1);
            return Fail(out, json, "sr-user-edit", nullptr, Cat("no 0xb411 answer within ", kAnswerTimeoutMs / 1000, " s"), 1);
        }
        return PrintEditAnswer(answer->pkt, json, out);
    }));

    RegisterVerb(Make("lookup", true, [](Link &link, const std::vector<std::string> &args,
                                          std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit lookup <shard-body-id> <sel1> <sel2> <char-name>  (WRITE: sends 0x4007, the edit-carrying family; "
            "selector meaning is CAPTURE_GATED)";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickText(a, 3, kMaxCharNameBytes, "character name", usage, name, out)) return 2;
        return RunRelayed(link, args, out, body_id, BuildCharLookup(sel1, sel2, name));
    }));

    RegisterVerb(Make("guild", true, [](Link &link, const std::vector<std::string> &args,
                                         std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit guild <shard-body-id> <sel1> <sel2> <guild-name>  (WRITE: sends 0x4007, the edit-carrying family; "
            "selector meaning is CAPTURE_GATED)";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickText(a, 3, kMaxCharNameBytes, "guild name", usage, name, out)) return 2;
        return RunRelayed(link, args, out, body_id, BuildGuildLookup(sel1, sel2, name));
    }));

    RegisterVerb(Make("delete", true, [](Link &link, const std::vector<std::string> &args,
                                         std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit delete <shard-body-id> <sel1> <sel2> <char-name> [hex-tail]";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        std::string name;
        std::vector<uint8_t> tail_bytes;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickText(a, 3, kMaxCharNameBytes, "character name", usage, name, out)) return 2;
        if (a.size() > 4 && !PickHex(a, 4, usage, tail_bytes, out)) return 2;
        // The confirmed delete (:14177-:14181) has no tail; the full-record variant (:14228-:14240) has
        // eight CAPTURE_GATED fields, which the caller supplies as hex bytes.
        const silkroad::net::Packet req =
            tail_bytes.empty() ? BuildCharDelete(sel1, sel2, name)
                               : BuildCharDeleteFull(sel1, sel2, name, BytesToParts(tail_bytes));
        return RunRelayed(link, args, out, body_id, req);
    }));

    RegisterVerb(Make("char-edit", true, [](Link &link, const std::vector<std::string> &args,
                                            std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit char-edit <shard-body-id> <sel1> <sel2> <char-name> [hex-tail]";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        std::string name;
        std::vector<uint8_t> tail_bytes;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickText(a, 3, kMaxCharNameBytes, "character name", usage, name, out)) return 2;
        if (a.size() > 4 && !PickHex(a, 4, usage, tail_bytes, out)) return 2;
        return RunRelayed(link, args, out, body_id,
                          BuildCharEdit(sel1, sel2, name, BytesToParts(tail_bytes)));
    }));

    RegisterVerb(Make("item-edit", true, [](Link &link, const std::vector<std::string> &args,
                                            std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit item-edit <shard-body-id> <sel1> <sel2> <sel3> <item-serial>";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        uint8_t sel3 = 0;
        std::string serial;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickU8(a, 3, usage, sel3, out)) return 2;
        if (!PickText(a, 4, kMaxCharNameBytes, "serial", usage, serial, out)) return 2;
        return RunRelayed(link, args, out, body_id, BuildItemEdit(sel1, sel2, sel3, serial));
    }));

    RegisterVerb(Make("item-delete", true, [](Link &link, const std::vector<std::string> &args,
                                              std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage =
            "sr-user-edit item-delete <shard-body-id> <sel1> <sel2> <sel3> <item-serial> [hex-tail]";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        uint8_t sel3 = 0;
        std::string serial;
        std::vector<uint8_t> tail_bytes;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickU8(a, 3, usage, sel3, out)) return 2;
        if (!PickText(a, 4, kMaxCharNameBytes, "serial", usage, serial, out)) return 2;
        if (a.size() > 5 && !PickHex(a, 5, usage, tail_bytes, out)) return 2;
        return RunRelayed(link, args, out, body_id,
                          BuildItemDelete(sel1, sel2, sel3, serial, BytesToParts(tail_bytes)));
    }));

    RegisterVerb(Make("add-item", true, [](Link &link, const std::vector<std::string> &args,
                                           std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage =
            "sr-user-edit add-item <shard-body-id> <sel1> <sel2> <sel3> <item-serial> [hex-tail]";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        uint8_t sel3 = 0;
        std::string serial;
        std::vector<uint8_t> tail_bytes;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickU8(a, 3, usage, sel3, out)) return 2;
        if (!PickText(a, 4, kMaxCharNameBytes, "serial", usage, serial, out)) return 2;
        if (a.size() > 5 && !PickHex(a, 5, usage, tail_bytes, out)) return 2;
        return RunRelayed(link, args, out, body_id,
                          BuildAddItem(sel1, sel2, sel3, serial, BytesToParts(tail_bytes)));
    }));

    RegisterVerb(Make("rename", true, [](Link &link, const std::vector<std::string> &args,
                                         std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage =
            "sr-user-edit rename <shard-body-id> <sel1> <sel2> <hex-object-fields> <new-name>";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        std::vector<uint8_t> before_bytes;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickHex(a, 3, usage, before_bytes, out)) return 2;
        if (!PickText(a, 4, kMaxCharNameBytes, "new name", usage, name, out)) return 2;
        return RunRelayed(link, args, out, body_id,
                          BuildRenameChar(sel1, sel2, BytesToParts(before_bytes), name));
    }));

    RegisterVerb(Make("member-nick", true, [](Link &link, const std::vector<std::string> &args,
                                              std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage =
            "sr-user-edit member-nick <shard-body-id> <sel1> <sel2> <text1> [text2] [text3]";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        std::vector<std::string> nicks;
        for (size_t i = 3; i < a.size(); ++i) {
            std::string text;
            if (!PickText(a, i, kMaxCharNameBytes, "text", usage, text, out)) return 2;
            nicks.push_back(text);
        }
        if (nicks.size() != 3) {
            out << "usage: " << usage << "\n";
            return 2;
        }
        return RunRelayed(link, args, out, body_id, BuildMemberNick(sel1, sel2, nicks));
    }));

    RegisterVerb(Make("numeric", true, [](Link &link, const std::vector<std::string> &args,
                                          std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage =
            "sr-user-edit numeric <shard-body-id> <sel1> <sel2> <text1> <text2> <flag> <value-u32> "
            "<mid-u16> <last-u32>";
        uint16_t body_id = 0;
        uint8_t sel1 = 0;
        uint8_t sel2 = 0;
        std::string text1;
        std::string text2;
        uint8_t flag = 0;
        uint32_t value = 0;
        uint16_t mid = 0;
        uint32_t last = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, sel1, out)) return 2;
        if (!PickU8(a, 2, usage, sel2, out)) return 2;
        if (!PickText(a, 3, kMaxCharNameBytes, "text1", usage, text1, out)) return 2;
        if (!PickText(a, 4, kMaxCharNameBytes, "text2", usage, text2, out)) return 2;
        if (!PickU8(a, 5, usage, flag, out)) return 2;
        if (!PickU32(a, 6, usage, value, out)) return 2;
        if (!PickU16(a, 7, usage, mid, out)) return 2;
        if (!PickU32(a, 8, usage, last, out)) return 2;
        return RunRelayed(link, args, out, body_id,
                          BuildNumericEdit(sel1, sel2, text1, text2, flag, value, mid, last));
    }));

    // The escape hatch for the selector shapes the export does not decode: any 0x4007 body as hex.
    RegisterVerb(Make("send", true, [](Link &link, const std::vector<std::string> &args,
                                       std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit send <shard-body-id> <hex-body>";
        uint16_t body_id = 0;
        std::vector<uint8_t> body;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickHex(a, 1, usage, body, out)) return 2;
        silkroad::net::Packet inner;
        inner.opcode = kInnerEdit;
        inner.body = body;
        return RunRelayed(link, args, out, body_id, inner);
    }));
}

}  // namespace smc::sr_user_edit