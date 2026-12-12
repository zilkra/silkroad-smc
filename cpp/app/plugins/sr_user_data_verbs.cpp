// sr_user_data: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_user_data.cpp.

#include "silkroad/smc/plugins/sr_user_data.h"
#include "plugins/sr_user_data_verbs.h"

#include "cli.h"
#include "silkroad/smc/link.h"
#include "text_safe.h"

#include <cmath>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc::sr_user_data {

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

// Positional arguments without the --json flag RunCli appends.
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

// An opcode argument: decimal, or hex with a 0x prefix.
bool ParseOpcode(const std::string &s, uint16_t &out) {
    unsigned long long v = 0;
    bool ok = false;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        for (size_t i = 2; i < s.size(); ++i) {
            const char c = s[i];
            unsigned digit = 0;
            if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a') + 10;
            else if (c >= 'A' && c <= 'F') digit = static_cast<unsigned>(c - 'A') + 10;
            else return false;
            v = v * 16 + digit;
            if (v > 0xffff) return false;
        }
        ok = true;
    } else {
        ok = ParseUnsigned(s, 0xffff, v);
    }
    if (!ok) return false;
    out = static_cast<uint16_t>(v);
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

// The inner opcodes this plugin's documentation knows (docs/plugins/SR_UserData.md: 0x4001, 0x4002,
// 0x4008 sent literally; 0x400c and 0x4010 are the answered slots). Nothing else may be relayed from here:
// the verbs that take an opcode must not become a "send any shard opcode" door that skips --yes.
bool KnownInnerOpcode(uint16_t op) {
    return op == 0x4001 || op == 0x4002 || op == 0x4008 || op == 0x400c || op == 0x4010;
}

bool PickOpcode(const std::vector<std::string> &a, size_t i, const char *usage, uint16_t &out,
                std::ostream &os) {
    if (i >= a.size() || !ParseOpcode(a[i], out)) {
        os << "usage: " << usage << "\n";
        return false;
    }
    if (!KnownInnerOpcode(out)) {
        os << "error: inner opcode is not one this plugin knows (0x4001, 0x4002, 0x4008, 0x400c, 0x4010)\nusage: "
           << usage << "\n";
        return false;
    }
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

// A position as the game stores it. A value that is not a number has no JSON form.
std::string PosText(float v, bool json) {
    if (!std::isfinite(v)) return json ? "null" : "?";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.4f", static_cast<double>(v));
    return buf;
}

void PrintUserPage(const UserPage &u, bool json, std::ostream &out) {
    if (json) {
        out << "\"refCode\":" << JsonString(u.ref_code) << ",\"level\":" << static_cast<unsigned>(u.level)
            << ",\"maxLevel\":" << static_cast<unsigned>(u.max_level) << ",\"exp\":" << u.exp << ",\"skillExp\":"
            << u.skill_exp << ",\"strength\":" << u.strength << ",\"intellect\":" << u.intellect << ",\"gold\":"
            << u.gold << ",\"skillPoints\":" << u.skill_points << ",\"hwanCount\":"
            << static_cast<unsigned>(u.hwan_count) << ",\"hp\":" << u.hp << ",\"mp\":" << u.mp << ",\"regionName\":"
            << JsonString(u.region_name) << ",\"region\":" << u.region << ",\"posX\":" << PosText(u.pos_x, true)
            << ",\"posY\":" << PosText(u.pos_y, true) << ",\"posZ\":" << PosText(u.pos_z, true) << ",\"lastLogout\":"
            << JsonString(u.last_logout) << ",\"a\":" << static_cast<unsigned>(u.a) << ",\"b\":" << JsonString(u.b)
            << ",\"j\":" << u.j << ",\"s\":" << static_cast<unsigned>(u.s) << ",\"t\":" << u.t << ",\"u\":" << u.u
            << ",\"w\":" << JsonString(u.w) << ",\"x\":" << JsonString(u.x)
            << ",\"y\":" << static_cast<unsigned>(u.y) << ",\"z\":" << static_cast<unsigned>(u.z)
            << ",\"aa\":" << u.aa << ",\"ab\":" << u.ab << ",\"ac\":" << u.ac;
        return;
    }
    out << "  model: " << SafeText(u.ref_code) << "\n"
        << "  level: " << static_cast<unsigned>(u.level) << " (highest " << static_cast<unsigned>(u.max_level) << ")\n"
        << "  exp: " << u.exp << ", skill exp: " << u.skill_exp << ", skill points: " << u.skill_points << "\n"
        << "  gold: " << u.gold << "\n"
        << "  strength: " << u.strength << ", intellect: " << u.intellect << "\n"
        << "  hp: " << u.hp << ", mp: " << u.mp << ", hwan count: " << static_cast<unsigned>(u.hwan_count) << "\n"
        << "  position: " << SafeText(u.region_name) << " (region " << u.region << ") " << PosText(u.pos_x, false) << ' '
        << PosText(u.pos_y, false) << ' ' << PosText(u.pos_z, false) << "\n"
        << "  last logout: " << SafeText(u.last_logout) << "\n"
        << "  unnamed fields a/b/j/s/t/u/w/x/y/z/aa/ab/ac: " << static_cast<unsigned>(u.a) << " / " << SafeText(u.b)
        << " / " << u.j << " / " << static_cast<unsigned>(u.s) << " / " << u.t << " / " << u.u << " / " << SafeText(u.w)
        << " / " << SafeText(u.x) << " / " << static_cast<unsigned>(u.y) << " / " << static_cast<unsigned>(u.z) << " / "
        << u.aa << " / " << u.ab << " / " << u.ac << "\n";
}

// The retail shard answers a 0x4001 history query with 0x8001 (live check 2026-12-11: `{02 07}` for a serial it does
// not know). The retail plugin has no handler for it (SR_UserData.md), so only the failure shape {02, error code}
// is read here; any other body is shown raw.
constexpr uint16_t kOpHistoryAnswer = 0x8001;

int PrintAnswer(const silkroad::net::Packet &pkt, bool json, std::ostream &out) {
    if (pkt.opcode == kOpHistoryAnswer) {
        const bool failed = pkt.body.size() >= 2 && pkt.body[0] == 2;
        if (json) {
            out << "{\"opcode\":\"0x8001\",\"ok\":" << (failed ? "false" : "true");
            if (failed) out << ",\"errorCode\":" << static_cast<unsigned>(pkt.body[1]);
            else out << ",\"payload\":\"" << Hex(pkt.body) << "\"";
            out << "}\n";
        } else if (failed) {
            out << "history request failed, error code " << static_cast<unsigned>(pkt.body[1]) << "\n";
        } else {
            out << "0x8001 history answer, " << pkt.body.size() << " byte(s): " << Hex(pkt.body) << "\n";
        }
        return failed ? 1 : 0;
    }
    if (pkt.opcode == kOpRelayError) {
        RelayError f;
        std::string why;
        if (!ParseRelayError(pkt, f, why)) {
            return Fail(out, json, nullptr, nullptr, Cat("malformed relay failure: ", why), 1);
        }
        return Fail(out, json, nullptr, nullptr,
                    Cat("the GlobalManager could not relay ", OpcodeText(f.opcode), " to body ", f.body_id), 1);
    }
    if (pkt.opcode == kOpPageData) {
        PageDataResult r;
        std::string why;
        if (!ParsePageData(pkt, r, why)) {
            return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8002 body: ", why), 1);
        }
        if (json) {
            out << "{\"opcode\":\"0x8002\",\"ok\":" << (r.failed ? "false" : "true") << ",\"result\":"
                << static_cast<unsigned>(r.result);
            if (r.failed) out << ",\"errorCode\":" << static_cast<unsigned>(r.error_code);
            else {
                out << ",\"page\":" << static_cast<unsigned>(r.page);
                if (r.has_user_page) {
                    out << ',';
                    PrintUserPage(r.user, true, out);
                } else {
                    out << ",\"payload\":\"" << Hex(r.payload) << "\"";
                }
            }
            out << "}\n";
        } else if (r.failed) {
            out << "page request failed, error code " << static_cast<unsigned>(r.error_code) << "\n";
        } else if (r.has_user_page) {
            out << "0x8002 page 1 (user/character):\n";
            PrintUserPage(r.user, false, out);
        } else {
            out << "0x8002 page " << static_cast<unsigned>(r.page) << ", " << r.payload.size()
                << " byte(s) of undecoded payload: " << Hex(r.payload) << "\n";
        }
        return r.failed ? 1 : 0;
    }
    if (pkt.opcode == kOpNickPage) {
        NickPageResult r;
        std::string why;
        if (!ParseNickPage(pkt, r, why)) {
            return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8008 body: ", why), 1);
        }
        if (json) {
            out << "{\"opcode\":\"0x8008\",\"ok\":" << (r.failed ? "false" : "true") << ",\"result\":"
                << static_cast<unsigned>(r.result);
            if (r.failed) out << ",\"errorCode\":" << static_cast<unsigned>(r.error_code);
            else {
                out << ",\"flag\":" << static_cast<unsigned>(r.flag) << ",\"shard\":" << r.shard
                    << ",\"entries\":[";
                for (size_t i = 0; i < r.entries.size(); ++i) {
                    if (i) out << ',';
                    out << "{\"name\":" << JsonString(r.entries[i].name)
                        << ",\"nick\":" << JsonString(r.entries[i].nick) << "}";
                }
                out << ']';
            }
            out << "}\n";
        } else if (r.failed) {
            out << "nickname request failed, error code " << static_cast<unsigned>(r.error_code) << "\n";
        } else {
            out << "0x8008 page: shard " << r.shard << ", " << r.entries.size() << " entr(ies)\n";
            for (const NickEntry &e : r.entries) {
                out << "  " << SafeText(e.name) << " : " << SafeText(e.nick) << "\n";
            }
        }
        return r.failed ? 1 : 0;
    }
    if (pkt.opcode == kOpItemPage) {
        ItemPageResult r;
        std::string why;
        if (!ParseItemPage(pkt, r, why)) {
            return Fail(out, json, nullptr, nullptr, Cat("malformed 0x800c body: ", why), 1);
        }
        if (json) {
            out << "{\"opcode\":\"0x800c\",\"ok\":" << (r.failed ? "false" : "true") << ",\"result\":"
                << static_cast<unsigned>(r.result);
            if (r.failed) out << ",\"errorCode\":" << static_cast<unsigned>(r.error_code);
            else {
                out << ",\"first\":" << static_cast<unsigned>(r.first) << ",\"second\":"
                    << static_cast<unsigned>(r.second) << ",\"records\":[";
                for (size_t i = 0; i < r.records.size(); ++i) {
                    if (i) out << ',';
                    out << '"' << Hex(r.records[i]) << '"';
                }
                out << ']';
            }
            out << "}\n";
        } else if (r.failed) {
            out << "item request failed, error code " << static_cast<unsigned>(r.error_code) << "\n";
        } else {
            out << "0x800c page: " << r.records.size() << " record(s) of 23 undecoded byte(s)\n";
            for (const std::vector<uint8_t> &rec : r.records) out << "  " << Hex(rec) << "\n";
        }
        return r.failed ? 1 : 0;
    }
    if (pkt.opcode == kOpUnionPage) {
        UnionPageResult r;
        std::string why;
        if (!ParseUnionPage(pkt, r, why)) {
            return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8010 body: ", why), 1);
        }
        if (json) {
            out << "{\"opcode\":\"0x8010\",\"ok\":" << (r.failed ? "false" : "true") << ",\"result\":"
                << static_cast<unsigned>(r.result);
            if (r.failed) out << ",\"errorCode\":" << static_cast<unsigned>(r.error_code);
            else {
                out << ",\"flag\":" << static_cast<unsigned>(r.flag);
                if (r.has_union) {
                    out << ",\"unionName\":" << JsonString(r.union_name) << ",\"field\":" << r.field
                        << ",\"value\":" << r.value << ",\"members\":[";
                    for (size_t i = 0; i < r.members.size(); ++i) {
                        if (i) out << ',';
                        out << "{\"name\":" << JsonString(r.members[i].name) << ",\"rank\":"
                            << static_cast<unsigned>(r.members[i].rank) << ",\"rankName\":"
                            << JsonString(UnionRankName(r.members[i].rank)) << "}";
                    }
                    out << "],\"records\":[";
                    for (size_t i = 0; i < r.records.size(); ++i) {
                        if (i) out << ',';
                        out << r.records[i];
                    }
                    out << ']';
                }
            }
            out << "}\n";
        } else if (r.failed) {
            out << "union request failed, error code " << static_cast<unsigned>(r.error_code) << "\n";
        } else if (!r.has_union) {
            out << "0x8010 page: nothing to show (flag " << static_cast<unsigned>(r.flag) << ")\n";
        } else {
            out << "union " << SafeText(r.union_name) << ", field " << r.field << ", value " << r.value
                << ", " << r.members.size() << " member(s)\n";
            for (const UnionMember &m : r.members) {
                out << "  " << SafeText(m.name) << " : " << UnionRankName(m.rank) << " ("
                    << static_cast<unsigned>(m.rank) << ")\n";
            }
            for (uint32_t v : r.records) out << "  record " << v << "\n";
            out << "  siege flags " << static_cast<unsigned>(r.siege_flags) << ", " << r.siege_entries.size()
                << " entr" << (r.siege_entries.size() == 1 ? "y" : "ies") << "\n";
            for (const auto &e : r.siege_entries)
                out << "    " << static_cast<unsigned>(e.first) << " : " << SafeText(e.second) << "\n";
        }
        return r.failed ? 1 : 0;
    }
    out << "answer " << OpcodeText(pkt.opcode) << ": " << pkt.body.size() << " byte(s)\n";
    if (json) out << "{\"opcode\":\"" << OpcodeText(pkt.opcode) << "\",\"body\":\"" << Hex(pkt.body) << "\"}\n";
    return 0;
}

// Sends one relayed query and prints the first answer among the four pages (or the relay failure).
int RunQuery(Link &link, const std::vector<std::string> &args, std::ostream &out, const char *verb,
             uint16_t body_id, const silkroad::net::Packet &inner) {
    const bool json = HasFlag(args, "--json");
    if (!link.SendToShard(body_id, inner)) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const auto answer =
        WaitFor(link, {kOpPageData, kOpNickPage, kOpItemPage, kOpUnionPage, kOpHistoryAnswer, kOpRelayError}, kAnswerTimeoutMs);
    if (!answer->got) {
        if (!link.connected()) return Fail(out, json, "sr-user-data", verb, "the session is closed", 1);
        return Fail(out, json, "sr-user-data", verb, Cat("no answer within ", kAnswerTimeoutMs / 1000, " s"), 1);
    }
    return PrintAnswer(answer->pkt, json, out);
}

Verb Make(const std::string &name, bool writes,
          std::function<int(Link &, const std::vector<std::string> &, std::ostream &)> run) {
    Verb v;
    v.plugin = "sr-user-data";
    v.name = name;
    v.writes = writes;
    v.run = std::move(run);
    return v;
}

}  // namespace

// ---- verbs --------------------------------------------------------------------------------------

void RegisterSrUserDataVerbs() {
    RegisterVerb(Make("history", false, [](Link &link, const std::vector<std::string> &args,
                                           std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data history <shard-body-id> <item-serial-text>";
        uint16_t body_id = 0;
        std::string serial;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickText(a, 1, 0xffff, "serial", usage, serial, out)) return 2;
        // The plugin registers no 0x8001 slot, but the retail shard answers 0x8001 (live check).
        return RunQuery(link, args, out, "history", body_id, BuildHistoryBySerial(serial));
    }));

    RegisterVerb(Make("detail", false, [](Link &link, const std::vector<std::string> &args,
                                          std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data detail <shard-body-id> <page> <char-name> [extra-u32]";
        uint16_t body_id = 0;
        uint8_t page = 0;
        std::string name;
        uint32_t extra = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, page, out)) return 2;
        if (!PickText(a, 2, kMaxNameBytes, "character name", usage, name, out)) return 2;
        if (a.size() > 3 && !PickU32(a, 3, usage, extra, out)) return 2;
        return RunQuery(link, args, out, "detail", body_id, BuildCharDetail(page, name, extra));
    }));

    RegisterVerb(Make("nick", false, [](Link &link, const std::vector<std::string> &args,
                                        std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data nick <shard-body-id> <mode-1-3> <nickname>";
        uint16_t body_id = 0;
        uint8_t mode = 0;
        std::string nick;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, mode, out)) return 2;
        if (!PickText(a, 2, kMaxNameBytes, "nickname", usage, nick, out)) return 2;
        return RunQuery(link, args, out, "nick", body_id, BuildNickSearch(mode, nick));
    }));

    // char / guild share one shape; the opcode and selector are capture-gated (inventory open question 1), so these
    // verbs (like item, char-item, siege and refresh) count as writes: they need --yes.
    auto name_search = [](const char *verb, bool guild) {
        return Make(verb, true, [guild](Link &link, const std::vector<std::string> &args,
                                         std::ostream &out) {
            const std::vector<std::string> a = Positional(args);
            const std::string usage = std::string("sr-user-data ") + (guild ? "guild" : "char") +
                                      " <shard-body-id> <inner-opcode> <selector> <name>";
            uint16_t body_id = 0;
            uint16_t opcode = 0;
            uint8_t selector = 0;
            std::string name;
            if (!PickU16(a, 0, usage.c_str(), body_id, out)) return 2;
            if (!PickOpcode(a, 1, usage.c_str(), opcode, out)) return 2;
            if (!PickU8(a, 2, usage.c_str(), selector, out)) return 2;
            if (!PickText(a, 3, kMaxNameBytes, guild ? "guild name" : "character name", usage.c_str(),
                          name, out)) return 2;
            return RunQuery(link, args, out, guild ? "guild" : "char", body_id,
                            BuildNameSearch(opcode, selector, name));
        });
    };
    RegisterVerb(name_search("char", false));
    RegisterVerb(name_search("guild", true));

    RegisterVerb(Make("item", true, [](Link &link, const std::vector<std::string> &args,
                                        std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage =
            "sr-user-data item <shard-body-id> <inner-opcode> <selector> <key>";
        uint16_t body_id = 0;
        uint16_t opcode = 0;
        uint8_t selector = 0;
        std::string key;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickOpcode(a, 1, usage, opcode, out)) return 2;
        if (!PickU8(a, 2, usage, selector, out)) return 2;
        if (!PickText(a, 3, kMaxNameBytes, "key", usage, key, out)) return 2;
        return RunQuery(link, args, out, "item", body_id, BuildItemSearch(opcode, selector, key));
    }));

    RegisterVerb(WithFlag("--page7", Make("char-item", true, [](Link &link, const std::vector<std::string> &args,
                                             std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage =
            "sr-user-data char-item <shard-body-id> <inner-opcode> <selector> <char-name> [--page7]";
        uint16_t body_id = 0;
        uint16_t opcode = 0;
        uint8_t selector = 0;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickOpcode(a, 1, usage, opcode, out)) return 2;
        if (!PickU8(a, 2, usage, selector, out)) return 2;
        if (!PickText(a, 3, kMaxNameBytes, "character name", usage, name, out)) return 2;
        return RunQuery(link, args, out, "char-item", body_id,
                        BuildCharItemSearch(opcode, selector, name, HasFlag(a, "--page7")));
    })));

    RegisterVerb(Make("siege", true, [](Link &link, const std::vector<std::string> &args,
                                         std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data siege <shard-body-id> <inner-opcode> <selector> <value-u64>";
        uint16_t body_id = 0;
        uint16_t opcode = 0;
        uint8_t selector = 0;
        uint64_t value = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickOpcode(a, 1, usage, opcode, out)) return 2;
        if (!PickU8(a, 2, usage, selector, out)) return 2;
        if (!PickU64(a, 3, 0xffffffffffffffffull, usage, value, out)) return 2;
        return RunQuery(link, args, out, "siege", body_id, BuildSiegeSearch(opcode, selector, value));
    }));

    RegisterVerb(Make("refresh", true, [](Link &link, const std::vector<std::string> &args,
                                            std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data refresh <shard-body-id> <inner-opcode> <first> <second>";
        uint16_t body_id = 0;
        uint16_t opcode = 0;
        uint8_t first = 0;
        uint8_t second = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickOpcode(a, 1, usage, opcode, out)) return 2;
        if (!PickU8(a, 2, usage, first, out)) return 2;
        if (!PickU8(a, 3, usage, second, out)) return 2;
        return RunQuery(link, args, out, "refresh", body_id, BuildTwoKeyRefresh(opcode, first, second));
    }));
}

}  // namespace silkroad::smc::sr_user_data