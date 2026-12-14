// sr_user_data: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_user_data.cpp.
//
// Every request of this plugin is a read, so every verb is registered as a read. No verb takes an inner opcode or a
// free selector byte: the opcode is fixed in each builder and the page is checked against the pages retail sends.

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
                        << ",\"value\":" << r.value << ",\"introduction\":" << JsonString(r.introduction)
                        << ",\"introductionFlag\":" << static_cast<unsigned>(r.introduction_flag) << ",\"members\":[";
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
            if (!r.introduction.empty()) out << "  introduction: " << SafeText(r.introduction) << "\n";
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
        const char *usage = "sr-user-data history <shard-body-id> <item-serial>   (the serial is a decimal number)";
        uint16_t body_id = 0;
        std::string serial;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickText(a, 1, 20, "serial", usage, serial, out)) return 2;
        unsigned long long unused = 0;
        if (!ParseUnsigned(serial, 0xffffffffffffffffull, unused)) {
            out << "error: the serial must be a decimal number\nusage: " << usage << "\n";
            return 2;
        }
        return RunQuery(link, args, out, "history", body_id, BuildHistoryBySerial(serial));
    }));

    // detail takes any page retail sends; char, guild, guild-storage and char-item are the same request with the pages
    // grouped by what the name is.
    auto page_verb = [](const char *verb, const char *usage_tail, const char *what, std::vector<uint8_t> pages) {
        return Make(verb, false, [verb, usage_tail, what, pages](Link &link, const std::vector<std::string> &args,
                                                                  std::ostream &out) {
            const std::vector<std::string> a = Positional(args);
            const std::string usage = std::string("sr-user-data ") + verb + " " + usage_tail;
            uint16_t body_id = 0;
            uint8_t page = 0;
            std::string name;
            if (!PickU16(a, 0, usage.c_str(), body_id, out)) return 2;
            if (!PickU8(a, 1, usage.c_str(), page, out)) return 2;
            bool allowed = false;
            for (uint8_t p : pages) allowed = allowed || p == page;
            if (!allowed) {
                out << "error: this page is not one of the pages of this verb\nusage: " << usage << "\n";
                return 2;
            }
            if (!PickText(a, 2, kMaxNameBytes, what, usage.c_str(), name, out)) return 2;
            return RunQuery(link, args, out, verb, body_id, BuildCharDetail(page, name, 0));
        });
    };
    RegisterVerb(page_verb("char", "<shard-body-id> <page 1|5|6|9> <character-name>", "character name", {1, 5, 6, 9}));
    RegisterVerb(page_verb("guild", "<shard-body-id> <page 8|12> <guild-name>", "guild name", {8, 0xc}));
    RegisterVerb(page_verb("char-item", "<shard-body-id> <page 2|3|4|7|14> <character-name>", "character name",
                           {2, 3, 4, 7, 0xe}));

    RegisterVerb(Make("detail", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data detail <shard-body-id> <page 1-12|14> <name> [row-data-u32]   "
                            "(row-data only for page 10)";
        uint16_t body_id = 0;
        uint8_t page = 0;
        std::string name;
        uint32_t extra = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, page, out)) return 2;
        if (!PickText(a, 2, kMaxNameBytes, "name", usage, name, out)) return 2;
        if (a.size() > 3 && !PickU32(a, 3, usage, extra, out)) return 2;
        const silkroad::net::Packet req = BuildCharDetail(page, name, extra);
        if (req.opcode == 0) {
            out << "error: not a page retail sends, or row-data given for a page that has none\nusage: " << usage << "\n";
            return 2;
        }
        return RunQuery(link, args, out, "detail", body_id, req);
    }));

    RegisterVerb(Make("guild-storage", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data guild-storage <shard-body-id> <guild-name>   (page 11)";
        uint16_t body_id = 0;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickText(a, 1, kMaxNameBytes, "guild name", usage, name, out)) return 2;
        return RunQuery(link, args, out, "guild-storage", body_id, BuildCharDetail(0xb, name, 0));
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

    RegisterVerb(Make("siege", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data siege <shard-body-id> <fortress-id-u32>   (not zero)";
        uint16_t body_id = 0;
        uint32_t id = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU32(a, 1, usage, id, out)) return 2;
        if (id == 0) {
            out << "error: the fortress id is zero\nusage: " << usage << "\n";
            return 2;
        }
        return RunQuery(link, args, out, "siege", body_id, BuildSiegeSearch(id));
    }));

    RegisterVerb(Make("refresh", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-data refresh <shard-body-id> <first-u8> <second-u8>   (trijob ranking, 0x400c)";
        uint16_t body_id = 0;
        uint8_t first = 0;
        uint8_t second = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU8(a, 1, usage, first, out)) return 2;
        if (!PickU8(a, 2, usage, second, out)) return 2;
        return RunQuery(link, args, out, "refresh", body_id, BuildTwoKeyRefresh(first, second));
    }));
}

}  // namespace silkroad::smc::sr_user_data
