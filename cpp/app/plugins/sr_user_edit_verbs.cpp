// sr_user_edit: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_user_edit.cpp.
//
// No verb takes selector bytes: every verb sends one fixed (mode, page[, sub]) of SR_UserEdit.dll. The reading verbs (account, lookup,
// char-info, characters, guild-info, member-nick-lookup, item-search) build only mode 0 and are registered as reads; the writing verbs (delete, rename, member-nick) are registered as
// writes and need --yes.

#include "silkroad/smc/plugins/sr_user_edit.h"
#include "plugins/sr_user_edit_verbs.h"

#include "cli.h"
#include "silkroad/smc/link.h"
#include "text_safe.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc::sr_user_edit {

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
        if (r.failed) {
            return Fail(out, json, nullptr, nullptr,
                        Cat("the server answered \"failed\": query error ", static_cast<unsigned>(r.error_code), " (",
                            EditErrorText(r.error_code), ")"), 1);
        }
        // The page payloads are not decoded, so the body after mode and page is reported verbatim.
        if (json) {
            out << "{\"opcode\":\"0x8007\",\"ok\":true,\"mode\":" << static_cast<unsigned>(r.mode) << ",\"page\":"
                << static_cast<unsigned>(r.page) << ",\"bytes\":" << r.payload.size() << ",\"payload\":\"" << Hex(r.payload)
                << "\"}\n";
        } else {
            out << "0x8007 answer: mode " << static_cast<unsigned>(r.mode) << ", page " << static_cast<unsigned>(r.page) << ", "
                << r.payload.size() << " byte(s)";
            if (!r.payload.empty()) out << ": " << Hex(r.payload);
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
        if (r.failed) {
            return Fail(out, json, nullptr, nullptr,
                        Cat("the server answered \"failed\": ", r.error_code == 1 ? "cannot find user" : "internal error",
                            " (code ", static_cast<unsigned>(r.error_code), ")"), 1);
        }
        if (json) {
            out << "{\"opcode\":\"0xb411\",\"ok\":true,\"jid\":" << r.jid << "}\n";
        } else {
            out << "user JID " << r.jid << "\n";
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
        return Fail(out, json, nullptr, nullptr, "the request does not fit its field widths", 2);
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

    // Reads: fixed mode 0, so none of them can change anything on the shard.
    RegisterVerb(Make("lookup", false, [](Link &link, const std::vector<std::string> &args,
                                          std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit lookup <shard-body-id> <char-name>   (read: mode 0, page 3)";
        uint16_t body_id = 0;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickText(a, 1, kMaxCharNameBytes, "character name", usage, name, out)) return 2;
        return RunRelayed(link, args, out, body_id, BuildCharLookup(kModeRead, 3, name));
    }));

    RegisterVerb(Make("char-info", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit char-info <shard-body-id> <position|pk|occupation|occupation-nick|timed-jobs|"
                            "training-camp|training-camp-members> <char-name>   (read)";
        static const struct { const char *name; uint8_t page; } kinds[] = {
            {"position", 0}, {"pk", 6}, {"occupation", 7}, {"occupation-nick", 0xe},
            {"timed-jobs", 0xc}, {"training-camp", 0xf}, {"training-camp-members", 0x11},
        };
        uint16_t body_id = 0;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        for (const auto &kind : kinds) {
            if (a.size() != 3 || a[1] != kind.name) continue;
            if (!PickText(a, 2, kMaxCharNameBytes, "character name", usage, name, out)) return 2;
            return RunRelayed(link, args, out, body_id, BuildCharLookup(kModeRead, kind.page, name));
        }
        out << "usage: " << usage << "\n";
        return 2;
    }));

    RegisterVerb(Make("characters", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit characters <shard-body-id> <user-jid>   (read: mode 0, page 1; the JID is the one "
                            "`account` prints)";
        uint16_t body_id = 0;
        uint32_t jid = 0;
        if (!PickU16(a, 0, usage, body_id, out) || !PickU32(a, 1, usage, jid, out)) return 2;
        return RunRelayed(link, args, out, body_id, BuildAccountCharacters(jid));
    }));

    RegisterVerb(Make("guild-info", false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit guild-info <shard-body-id> <guild|character> <guild-or-character-name>   "
                            "(read: mode 0, page 4)";
        uint16_t body_id = 0;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (a.size() != 3 || (a[1] != "guild" && a[1] != "character")) {
            out << "usage: " << usage << "\n";
            return 2;
        }
        if (!PickText(a, 2, kMaxCharNameBytes, "name", usage, name, out)) return 2;
        return RunRelayed(link, args, out, body_id,
                          BuildGuildData(a[1] == "guild" ? GuildKey::GuildName : GuildKey::CharacterName, name));
    }));

    // `guild` is the name this verb had up to v0.7.1. It stays, so scripts keep working.
    for (const char *verb : {"member-nick-lookup", "guild"}) {
        RegisterVerb(Make(verb, false, [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
            const std::vector<std::string> a = Positional(args);
            const char *usage = "sr-user-edit member-nick-lookup <shard-body-id> <guild-name>   (read: mode 0, page 0xd)";
            uint16_t body_id = 0;
            std::string name;
            if (!PickU16(a, 0, usage, body_id, out)) return 2;
            if (!PickText(a, 1, kMaxCharNameBytes, "guild name", usage, name, out)) return 2;
            return RunRelayed(link, args, out, body_id, BuildGuildLookup(kModeRead, 0xd, name));
        }));
    }

    RegisterVerb(Make("item-search", false, [](Link &link, const std::vector<std::string> &args,
                                               std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit item-search <shard-body-id> <inventory|avatar|storage|guild-storage> "
                            "<name|serial> <character-or-guild-name|decimal-serial>   (read)";
        uint16_t body_id = 0;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (a.size() != 4) {
            out << "usage: " << usage << "\n";
            return 2;
        }
        uint8_t page = 0;
        if (a[1] == "inventory") page = 9;
        else if (a[1] == "avatar") page = 0x13;
        else if (a[1] == "storage") page = 0xa;
        else if (a[1] == "guild-storage") page = 0xb;
        else {
            out << "usage: " << usage << "\n";
            return 2;
        }
        silkroad::net::Packet req;
        if (a[2] == "name") {
            std::string name;
            if (!PickText(a, 3, kMaxCharNameBytes, "name", usage, name, out)) return 2;
            if (name.empty()) {
                out << "error: the name is empty\nusage: " << usage << "\n";
                return 2;
            }
            req = BuildItemSearch(page, name);
        } else if (a[2] == "serial") {
            uint64_t serial = 0;
            if (!PickU64(a, 3, 0xffffffffffffffffull, usage, serial, out)) return 2;
            req = BuildItemSearchBySerial(page, serial);
        } else {
            out << "usage: " << usage << "\n";
            return 2;
        }
        return RunRelayed(link, args, out, body_id, req);
    }));

    // Writes: fixed mode 1 and a fixed page, --yes required.
    RegisterVerb(Make("delete", true, [](Link &link, const std::vector<std::string> &args,
                                         std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit delete <shard-body-id> <char-name>   (WRITE: deletes the character permanently, mode 1, page 2)";
        uint16_t body_id = 0;
        std::string name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickText(a, 1, kMaxCharNameBytes, "character name", usage, name, out)) return 2;
        if (name.empty()) {
            out << "error: the character name is empty\nusage: " << usage << "\n";
            return 2;
        }
        return RunRelayed(link, args, out, body_id, BuildCharDelete(kModeWrite, 2, name));
    }));

    RegisterVerb(Make("rename", true, [](Link &link, const std::vector<std::string> &args,
                                         std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit rename <shard-body-id> <user-jid> <char-id> <old-name> <new-name>   "
                            "(WRITE: renames the character, mode 1, page 1; user-jid is the JID that `account` returns)";
        uint16_t body_id = 0;
        uint32_t jid = 0;
        uint32_t char_id = 0;
        std::string old_name;
        std::string new_name;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickU32(a, 1, usage, jid, out)) return 2;
        if (!PickU32(a, 2, usage, char_id, out)) return 2;
        if (!PickText(a, 3, kMaxCharNameBytes, "old name", usage, old_name, out)) return 2;
        if (!PickText(a, 4, kMaxCharNameBytes, "new name", usage, new_name, out)) return 2;
        if (old_name.empty() || new_name.empty()) {
            out << "error: a name is empty\nusage: " << usage << "\n";
            return 2;
        }
        return RunRelayed(link, args, out, body_id,
                          BuildRenameChar(kModeWrite, 1,
                                          {NumberPart(4, jid), NumberPart(4, 0), NumberPart(4, char_id), TextPart(old_name)},
                                          new_name));
    }));

    RegisterVerb(Make("member-nick", true, [](Link &link, const std::vector<std::string> &args,
                                              std::ostream &out) {
        const std::vector<std::string> a = Positional(args);
        const char *usage = "sr-user-edit member-nick <shard-body-id> <guild-name> <char-name> <new-nick>   "
                            "(WRITE: changes a guild member's nickname, mode 1, page 0xd)";
        uint16_t body_id = 0;
        std::string guild;
        std::string member;
        std::string nick;
        if (!PickU16(a, 0, usage, body_id, out)) return 2;
        if (!PickText(a, 1, kMaxCharNameBytes, "guild name", usage, guild, out)) return 2;
        if (!PickText(a, 2, kMaxCharNameBytes, "character name", usage, member, out)) return 2;
        if (!PickText(a, 3, kMaxCharNameBytes, "nickname", usage, nick, out)) return 2;
        return RunRelayed(link, args, out, body_id, BuildMemberNick(kModeWrite, 0xd, {guild, member, nick}));
    }));
}

}  // namespace silkroad::smc::sr_user_edit
