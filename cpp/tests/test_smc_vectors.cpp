// Runs the shared SMC test vectors (one folder per game build, format in the README of the vectors folder) against the
// C++ codecs. The .NET library reads the same files. c2s cases build a message from the fields and compare the bytes;
// s2c cases decode the body and compare every field.
#include "check.h"
#include "silkroad/smc/link.h"
#include "silkroad/smc/plugins/cas.h"
#include "silkroad/smc/plugins/concurrent_user_log.h"
#include "silkroad/smc/plugins/module_patch.h"
#include "silkroad/smc/plugins/notice.h"
#include "silkroad/smc/plugins/security.h"
#include "silkroad/smc/plugins/server_control.h"
#include "silkroad/smc/plugins/sr_notice.h"
#include "silkroad/smc/plugins/sr_scheduler.h"
#include "silkroad/smc/plugins/sr_statistics.h"
#include "silkroad/smc/plugins/sr_user_data.h"
#include "silkroad/smc/plugins/sr_user_edit.h"
#include "silkroad/smc/plugins/sr_user_log.h"
#include "silkroad/smc/plugins/sr_user_punishment.h"
#include "silkroad/smc/plugins/user_control.h"

#include <cstring>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace {

typedef std::vector<uint8_t> Bytes;

const char *const kBuild = "vsro-1.188";

namespace sc = silkroad::smc::server_control;
namespace cs = silkroad::smc::cas;
namespace mp = silkroad::smc::module_patch;

struct Case {
    std::string file;
    std::string name;
    std::map<std::string, std::string> fields;
};

std::string Trim(const std::string &s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    return s.substr(b, e - b);
}

std::string VectorsRoot() {
#ifdef SMC_VECTORS_DIR
    return SMC_VECTORS_DIR;
#else
    // Tests run from the repository root.
    return "tests/vectors/smc";
#endif
}

void Fail(const std::string &where, const std::string &what) {
    std::printf("FAIL %s: %s\n", where.c_str(), what.c_str());
    ++check::g_failures;
}

// Reads one vector file. A malformed file is reported as a failure and gives no cases.
std::vector<Case> Load(const std::string &file) {
    std::vector<Case> cases;
    const std::string path = VectorsRoot() + "/" + kBuild + "/" + file;
    std::ifstream in(path.c_str());
    if (!in) {
        Fail(file, "cannot open " + path);
        return cases;
    }
    Case cur;
    bool open = false, build_seen = false;
    std::string raw;
    while (std::getline(in, raw)) {
        const std::string line = Trim(raw);
        if (line.empty()) continue;
        if (line[0] == '#') {
            if (line == std::string("# build: ") + kBuild) build_seen = true;
            continue;
        }
        if (line.compare(0, 5, "case ") == 0) {
            if (open) { Fail(file, "case '" + cur.name + "' has no end"); return std::vector<Case>(); }
            cur = Case();
            cur.file = file;
            cur.name = Trim(line.substr(5));
            open = true;
        } else if (line == "end") {
            if (!open) { Fail(file, "'end' outside a case"); return std::vector<Case>(); }
            cases.push_back(cur);
            open = false;
        } else if (open) {
            const size_t eq = line.find('=');
            if (eq == std::string::npos) { Fail(file, "bad line '" + line + "'"); return std::vector<Case>(); }
            cur.fields[Trim(line.substr(0, eq))] = Trim(line.substr(eq + 1));
        } else {
            Fail(file, "line outside a case: '" + line + "'");
            return std::vector<Case>();
        }
    }
    if (open) { Fail(file, "case '" + cur.name + "' has no end"); return std::vector<Case>(); }
    if (!build_seen) Fail(file, std::string("the '# build: ") + kBuild + "' line is missing");
    return cases;
}

// A case under test, with the field readers. A missing or malformed field fails the case.
class View {
public:
    explicit View(const Case &c) : c_(c) {}

    std::string Where() const { return c_.file + " " + c_.name; }

    bool Has(const std::string &key) const { return c_.fields.count(key) != 0; }

    std::string Raw(const std::string &key) const {
        const std::map<std::string, std::string>::const_iterator it = c_.fields.find(key);
        if (it == c_.fields.end()) {
            Fail(Where(), "missing field '" + key + "'");
            ok_ = false;
            return std::string();
        }
        return it->second;
    }

    // Plain text: '-' is empty, repeat:<char>:<count> is count copies.
    std::string Str(const std::string &key) const {
        const std::string v = Raw(key);
        if (v == "-") return std::string();
        if (v.compare(0, 7, "repeat:") == 0 && v.size() >= 10 && v[8] == ':') {
            return std::string(static_cast<size_t>(std::strtoul(v.c_str() + 9, nullptr, 10)), v[7]);
        }
        return v;
    }

    Bytes Hex(const std::string &key) const {
        const std::string v = Raw(key);
        Bytes out;
        if (v == "-") return out;
        if (v.size() % 2 != 0) { Fail(Where(), "'" + key + "' has an odd number of hex digits"); ok_ = false; return out; }
        for (size_t i = 0; i < v.size(); i += 2) {
            const int hi = Nibble(v[i]), lo = Nibble(v[i + 1]);
            if (hi < 0 || lo < 0) { Fail(Where(), "'" + key + "' has a bad hex digit"); ok_ = false; return Bytes(); }
            out.push_back(static_cast<uint8_t>((hi << 4) | lo));
        }
        return out;
    }

    // _u8, _u16, _u32: hex digits, 2, 4 or 8 of them.
    uint32_t Num(const std::string &key) const {
        const std::string v = Raw(key);
        const size_t want = key.size() > 3 && key.compare(key.size() - 3, 3, "_u8") == 0 ? 2
                          : key.size() > 4 && key.compare(key.size() - 4, 4, "_u16") == 0 ? 4 : 8;
        if (v.size() != want) { Fail(Where(), "'" + key + "' must have " + std::to_string(want) + " hex digits"); ok_ = false; return 0; }
        return static_cast<uint32_t>(std::strtoul(v.c_str(), nullptr, 16));
    }

    unsigned Dec(const std::string &key) const { return static_cast<unsigned>(std::strtoul(Raw(key).c_str(), nullptr, 10)); }

    bool Flag(const std::string &key) const { return Raw(key) == "1"; }

    // Compare helpers: one check per field.
    void Same(const char *what, const std::string &got, const std::string &want) const {
        check::eq(got, want, (Where() + ": " + what).c_str());
    }
    void SameBytes(const char *what, const Bytes &got, const Bytes &want) const { Same(what, ToHex(got), ToHex(want)); }
    void SameNum(const char *what, unsigned got, unsigned want) const { check::eq_u(got, want, (Where() + ": " + what).c_str()); }

    bool ok() const { return ok_; }

    static std::string ToHex(const Bytes &b) {
        static const char *digits = "0123456789abcdef";
        if (b.empty()) return "-";
        std::string s;
        for (size_t i = 0; i < b.size(); ++i) { s += digits[b[i] >> 4]; s += digits[b[i] & 15]; }
        return s;
    }

private:
    static int Nibble(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    }

    const Case &c_;
    mutable bool ok_ = true;
};

silkroad::net::Packet Pkt(const View &v) {
    silkroad::net::Packet p;
    p.opcode = static_cast<uint16_t>(v.Num("opcode_u16"));
    p.body = v.Hex("body");
    return p;
}

// c2s: the built message must match the case, or be refused (opcode 0, nothing to send).
void CheckBuilt(const View &v, const silkroad::net::Packet &built) {
    const std::string result = v.Has("result") ? v.Raw("result") : "ok";
    if (result == "refused") {
        v.SameNum("refused: opcode", built.opcode, 0);
        v.SameBytes("refused: body", built.body, Bytes());
        return;
    }
    v.SameNum("opcode", built.opcode, v.Num("opcode_u16"));
    v.SameBytes("body", built.body, v.Hex("body"));
}

std::string Join(const std::vector<std::string> &items) {
    if (items.empty()) return "-";
    std::string s;
    for (size_t i = 0; i < items.size(); ++i) { if (i) s += ","; s += items[i]; }
    return s;
}

std::string Hex4(unsigned v) {
    char b[8];
    std::snprintf(b, sizeof(b), "%04x", v & 0xffffu);
    return b;
}

std::string Hex8(unsigned v) {
    char b[12];
    std::snprintf(b, sizeof(b), "%08x", v);
    return b;
}

// A comma separated list of hex u32 values; '-' is the empty list.
std::vector<uint32_t> U32List(const View &v, const std::string &key) {
    std::vector<uint32_t> out;
    const std::string text = v.Raw(key);
    if (text.empty() || text == "-") return out;
    size_t start = 0;
    while (true) {
        const size_t comma = text.find(',', start);
        const std::string item = comma == std::string::npos ? text.substr(start) : text.substr(start, comma - start);
        out.push_back(static_cast<uint32_t>(std::strtoul(item.c_str(), nullptr, 16)));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return out;
}

// A comma separated list of plain texts; '-' is the empty list, 'repeat:<char>:<n>' is n copies.
std::vector<std::string> TextList(const View &v, const std::string &key) {
    std::vector<std::string> out;
    const std::string text = v.Raw(key);
    if (text.empty() || text == "-") return out;
    size_t start = 0;
    while (true) {
        const size_t comma = text.find(',', start);
        const std::string item = comma == std::string::npos ? text.substr(start) : text.substr(start, comma - start);
        if (item.compare(0, 7, "repeat:") == 0 && item.size() >= 10 && item[8] == ':') {
            out.push_back(std::string(static_cast<size_t>(std::strtoul(item.c_str() + 9, nullptr, 10)), item[7]));
        } else {
            out.push_back(item);
        }
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return out;
}

const char *ErrorName(silkroad::smc::LoginError e) {
    switch (e) {
        case silkroad::smc::LoginError::None: return "ok";
        case silkroad::smc::LoginError::Version: return "version";
        case silkroad::smc::LoginError::BadCredentials: return "bad_credentials";
        case silkroad::smc::LoginError::DbError: return "db_error";
        case silkroad::smc::LoginError::AccessDenied: return "access_denied";
        case silkroad::smc::LoginError::Timeout: return "timeout";
        case silkroad::smc::LoginError::Transport: return "transport";
        case silkroad::smc::LoginError::UnsupportedTarget: return "unsupported_target";
    }
    return "?";
}

void SessionCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "empty_request") {
        const std::string m = v.Raw("message");
        silkroad::net::Packet p;
        if (m == "keepalive") p = silkroad::smc::BuildKeepAlive();
        else if (m == "architecture") p = silkroad::smc::BuildArchitectureRequest();
        else if (m == "user_poll") p = silkroad::smc::BuildUserPollRequest();
        else { Fail(v.Where(), "unknown message '" + m + "'"); return; }
        CheckBuilt(v, p);
    } else if (kind == "ident") {
        CheckBuilt(v, silkroad::smc::BuildIdentRequest());
    } else if (kind == "ident_reply") {
        std::string name;
        const bool ok = silkroad::smc::ParseIdentName(Pkt(v), name);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok) v.Same("name", name, v.Str("name"));
    } else if (kind == "login_request") {
        CheckBuilt(v, silkroad::smc::BuildLoginRequest(v.Str("user"), v.Str("password")));
    } else if (kind == "login_result") {
        v.Same("error", ErrorName(silkroad::smc::ParseLoginResult(Pkt(v))), v.Raw("error"));
    } else if (kind == "architecture") {
        silkroad::smc::Architecture arch;
        const bool ok = silkroad::smc::ParseArchitecture(Pkt(v), arch, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            std::vector<std::string> counts, ids, users;
            for (size_t l = 0; l < silkroad::smc::kArchitectureListCount; ++l) counts.push_back(std::to_string(arch.lists[l].size()));
            for (uint16_t id : arch.ShardIds()) ids.push_back(Hex4(id));
            for (const Bytes &rec : arch.lists[silkroad::smc::kArchitectureShardList]) {
                users.push_back(Hex4(static_cast<unsigned>(rec[silkroad::smc::kShardUsersOffset] | (rec[silkroad::smc::kShardUsersOffset + 1] << 8))));
            }
            v.Same("counts", Join(counts), v.Raw("counts"));
            v.Same("shard_ids", Join(ids), v.Raw("shard_ids"));
            v.Same("shard_users", Join(users), v.Raw("shard_users"));
            if (v.Has("servers")) {
                std::vector<std::string> names, max_users, managers, servers;
                for (const auto &s : arch.Shards()) {
                    names.push_back(s.name);
                    max_users.push_back(Hex4(s.max_users));
                    managers.push_back(Hex4(s.shard_manager_id));
                }
                for (const auto &s : arch.Servers()) {
                    servers.push_back(Hex4(s.id) + ":" + s.program + ":" + Hex4(s.shard_id) + ":" + Hex4(s.certifier_id) + ":" +
                                      Hex4(s.port) + ":" + Hex8(s.state));
                }
                v.Same("shard_names", Join(names), v.Raw("shard_names"));
                v.Same("shard_max_users", Join(max_users), v.Raw("shard_max_users"));
                v.Same("shard_managers", Join(managers), v.Raw("shard_managers"));
                v.Same("servers", Join(servers), v.Raw("servers"));
            }
        }
    } else if (kind == "user_poll") {
        silkroad::smc::UserPoll poll;
        const bool ok = silkroad::smc::ParseUserPoll(Pkt(v), poll, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("b0_u8", poll.b0, v.Num("b0_u8"));
            v.SameNum("total_u32", poll.total, v.Num("total_u32"));
            v.SameNum("second_u32", poll.second, v.Num("second_u32"));
            v.SameNum("third_u32", poll.third, v.Num("third_u32"));
            std::vector<std::string> pairs;
            for (size_t i = 0; i < poll.shards.size(); ++i) pairs.push_back(Hex4(poll.shards[i].id) + ":" + Hex4(poll.shards[i].users));
            v.Same("shards", Join(pairs), v.Raw("shards"));
        }
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

void UserControlCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "request") {
        const std::string m = v.Raw("message");
        if (m == "query") CheckBuilt(v, silkroad::smc::user_control::BuildUserQuery(v.Str("text")));
        else if (m == "ban") CheckBuilt(v, silkroad::smc::user_control::BuildBan(v.Str("text")));
        else Fail(v.Where(), "unknown message '" + m + "'");
    } else if (kind == "user_list") {
        silkroad::smc::user_control::UserListResult page;
        const bool ok = silkroad::smc::user_control::ParseUserList(Pkt(v), page, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("page_u8", page.result, v.Num("page_u8"));
            v.SameNum("extra_u8", page.extra, v.Num("extra_u8"));
            v.SameNum("rows", static_cast<unsigned>(page.rows.size()), v.Dec("rows"));
            for (size_t i = 0; i < page.rows.size() && i < v.Dec("rows"); ++i) {
                const std::string r = "r" + std::to_string(i) + "_";
                const silkroad::smc::user_control::UserRow &row = page.rows[i];
                v.SameNum((r + "client_ip_u32").c_str(), row.client_ip, v.Num(r + "client_ip_u32"));
                v.SameNum((r + "jid_u32").c_str(), row.jid, v.Num(r + "jid_u32"));
                v.SameNum((r + "grade_u8").c_str(), row.grade, v.Num(r + "grade_u8"));
                v.SameBytes((r + "user_id").c_str(), Bytes(row.user_id.begin(), row.user_id.end()), v.Hex(r + "user_id"));
                v.SameNum((r + "content_u8").c_str(), row.content_id, v.Num(r + "content_u8"));
                v.SameNum((r + "shard_u16").c_str(), row.shard_id, v.Num(r + "shard_u16"));
                v.SameBytes((r + "login_time").c_str(), Bytes(row.login_time.begin(), row.login_time.end()), v.Hex(r + "login_time"));
                if (v.Has(r + "client_ip_text")) {
                    v.Same((r + "client_ip_text").c_str(), silkroad::smc::user_control::Ipv4Text(row.client_ip), v.Raw(r + "client_ip_text"));
                }
                if (v.Has(r + "login_time_text")) {
                    v.Same((r + "login_time_text").c_str(), silkroad::smc::user_control::LoginTimeText(row), v.Raw(r + "login_time_text"));
                }
            }
        }
    } else if (kind == "ban_result") {
        silkroad::smc::user_control::BanResult ban;
        const bool ok = silkroad::smc::user_control::ParseBanResult(Pkt(v), ban, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", ban.result, v.Num("result_u8"));
            v.Same("failed", ban.failed() ? "1" : "0", v.Raw("failed"));
            v.SameNum("reason_u8", ban.reason, v.Num("reason_u8"));
            const std::string text = silkroad::smc::user_control::BanReasonText(ban.reason);
            v.Same("reason_text", text.empty() ? "-" : text, v.Raw("reason_text"));
        }
    } else if (kind == "ban_reason_text") {
        const std::string text = silkroad::smc::user_control::BanReasonText(static_cast<uint8_t>(v.Num("reason_u8")));
        v.Same("text", text.empty() ? "-" : text, v.Raw("text"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

void ServerControlCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "request") {
        const std::string m = v.Raw("message");
        if (m == "faculty_poll") {
            CheckBuilt(v, sc::BuildFacultyPoll(static_cast<uint16_t>(v.Num("node_u16"))));
        } else if (m == "launch") {
            CheckBuilt(v, sc::BuildLaunchRequest(static_cast<uint16_t>(v.Num("node_u16"))));
        } else if (m == "shutdown") {
            CheckBuilt(v, sc::BuildShutdownRequest(static_cast<uint16_t>(v.Num("node_u16")), v.Flag("forced")));
        } else if (m == "service_start_stop") {
            CheckBuilt(v, sc::BuildServiceStartStop(v.Flag("start"), static_cast<uint16_t>(v.Num("node_u16"))));
        } else if (m == "perf_poll") {
            CheckBuilt(v, sc::BuildPerfPoll(static_cast<uint16_t>(v.Num("node_u16"))));
        } else if (m == "shard_name") {
            const std::optional<silkroad::net::Packet> p =
                sc::BuildShardNameChange(static_cast<uint16_t>(v.Num("shard_u16")), v.Str("name"));
            CheckBuilt(v, p ? *p : silkroad::net::Packet{});
        } else if (m == "shard_max_user") {
            CheckBuilt(v, sc::BuildShardMaxUser(static_cast<uint16_t>(v.Num("shard_u16")),
                                                static_cast<uint16_t>(v.Num("max_user_u16"))));
        } else if (m == "service_type") {
            CheckBuilt(v, sc::BuildServiceTypeChange(static_cast<uint16_t>(v.Num("shard_u16")),
                                                     static_cast<uint8_t>(v.Num("type_u8"))));
        } else if (m == "shard_service_list") {
            CheckBuilt(v, sc::BuildShardServiceListRequest());
        } else if (m == "refresh_article") {
            CheckBuilt(v, sc::BuildRefreshArticle());
        } else if (m == "refresh_franchise") {
            CheckBuilt(v, sc::BuildRefreshFranchiseIp());
        } else if (m == "suspect_user") {
            CheckBuilt(v, sc::BuildSuspectUserRequest(v.Num("command_u32"), U32List(v, "jids")));
        } else {
            Fail(v.Where(), "unknown message '" + m + "'");
        }
    } else if (kind == "raw_answer") {
        const std::string m = v.Raw("message");
        sc::RawAnswer a;
        bool ok = false;
        if (m == "topology_push") ok = sc::ParseTopologyPush(Pkt(v), a, why);
        else if (m == "faculty") ok = sc::ParseFacultyAnswer(Pkt(v), a, why);
        else if (m == "launch") ok = sc::ParseLaunchAnswer(Pkt(v), a, why);
        else if (m == "shutdown") ok = sc::ParseShutdownAnswer(Pkt(v), a, why);
        else if (m == "perf") ok = sc::ParsePerfAnswer(Pkt(v), a, why);
        else if (m == "service_type") ok = sc::ParseServiceTypeAnswer(Pkt(v), a, why);
        else if (m == "forced_shutdown") ok = sc::ParseForcedShutdownAnswer(Pkt(v), a, why);
        else { Fail(v.Where(), "unknown message '" + m + "'"); return; }
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") v.SameBytes("body", a.body, v.Hex("body"));
    } else if (kind == "article_answer") {
        sc::ArticleAnswer a;
        const bool ok = sc::ParseArticleAnswer(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("node_u16", a.node_id, v.Num("node_u16"));
            v.SameNum("result_u8", a.result, v.Num("result_u8"));
        }
    } else if (kind == "service_answer") {
        sc::ServiceAnswer a;
        const bool ok = sc::ParseServiceAnswer(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("first_u8", a.first, v.Num("first_u8"));
            v.SameNum("second_u8", a.second, v.Num("second_u8"));
            v.SameNum("third_u8", a.third, v.Num("third_u8"));
            v.SameNum("node_u16", a.node_id, v.Num("node_u16"));
        }
    } else if (kind == "shard_data") {
        sc::ShardDataAnswer a;
        const bool ok = sc::ParseShardDataAnswer(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", a.result, v.Num("result_u8"));
            v.SameNum("shard_u16", a.shard_id, v.Num("shard_u16"));
            v.SameNum("mode_u8", a.mode, v.Num("mode_u8"));
            v.Same("has_value", a.has_value ? "1" : "0", v.Raw("has_value"));
            v.SameBytes("name", Bytes(a.name.begin(), a.name.end()), v.Hex("name"));
            v.SameNum("max_user_u16", a.max_user, v.Num("max_user_u16"));
            v.Same("failed", a.failed() ? "1" : "0", v.Raw("failed"));
        }
    } else if (kind == "shard_service_list") {
        sc::ShardServiceList a;
        const bool ok = sc::ParseShardServiceList(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", a.result, v.Num("result_u8"));
            v.SameNum("entries", static_cast<unsigned>(a.entries.size()), v.Dec("entries"));
            for (size_t i = 0; i < a.entries.size() && i < v.Dec("entries"); ++i) {
                const std::string e = "e" + std::to_string(i) + "_";
                v.SameNum((e + "shard_u16").c_str(), a.entries[i].shard_id, v.Num(e + "shard_u16"));
                v.SameNum((e + "type_u8").c_str(), a.entries[i].service_type, v.Num(e + "type_u8"));
            }
            v.Same("failed", a.failed() ? "1" : "0", v.Raw("failed"));
        }
    } else if (kind == "franchise") {
        sc::FranchiseAnswer a;
        const bool ok = sc::ParseFranchiseAnswer(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", a.result, v.Num("result_u8"));
            v.SameNum("count_u32", a.count, v.Num("count_u32"));
            v.Same("ok", a.ok() ? "1" : "0", v.Raw("ok"));
        }
    } else if (kind == "suspect_user") {
        sc::SuspectUserAnswer a;
        const bool ok = sc::ParseSuspectUserAnswer(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u32", a.result, v.Num("result_u32"));
            v.SameNum("shard_u16", a.shard_id, v.Num("shard_u16"));
            v.SameNum("command_u32", a.command, v.Num("command_u32"));
            v.SameNum("count_u32", a.count, v.Num("count_u32"));
            std::vector<std::string> jids;
            for (uint32_t jid : a.jids) jids.push_back(Hex8(jid));
            v.Same("jids", Join(jids), v.Raw("jids"));
            v.Same("truncated", a.truncated ? "1" : "0", v.Raw("truncated"));
            v.Same("failed", a.failed() ? "1" : "0", v.Raw("failed"));
        }
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

void CasCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "request") {
        const std::string m = v.Raw("message");
        if (m == "char_lookup") {
            CheckBuilt(v, cs::BuildCharLookup(v.Str("name")));
        } else if (m == "char_lookup_flagged") {
            CheckBuilt(v, cs::BuildCharLookupFlagged(static_cast<uint8_t>(v.Num("flag_u8")), v.Str("name")));
        } else if (m == "chat_session") {
            cs::ChatSessionOp op;
            op.op = static_cast<uint8_t>(v.Num("op_u8"));
            op.arg = v.Num("arg_u32");
            op.text = v.Str("text");
            CheckBuilt(v, cs::BuildChatSessionOp(op));
        } else if (m == "chat_log") {
            CheckBuilt(v, cs::BuildChatLogRequest(v.Num("serial_u32"), static_cast<uint16_t>(v.Num("shard_u16")),
                                                  v.Str("character"), v.Str("conversation")));
        } else if (m == "search") {
            cs::SearchRequest req;
            req.begin = v.Str("begin");
            req.end = v.Str("end");
            req.category = static_cast<uint8_t>(v.Num("category_u8"));
            req.finish_type = static_cast<uint8_t>(v.Num("finish_type_u8"));
            req.shard_id = static_cast<uint16_t>(v.Num("shard_u16"));
            req.serial = v.Num("serial_u32");
            req.report_user = v.Str("report_user");
            req.report_char = v.Str("report_char");
            req.target_char = v.Str("target_char");
            CheckBuilt(v, cs::BuildSearch(req));
        } else if (m == "search_query") {
            CheckBuilt(v, cs::BuildSearchQuery(static_cast<uint16_t>(v.Num("shard_u16")),
                                               static_cast<uint8_t>(v.Num("query_by_u8")), v.Str("query"), v.Str("begin"),
                                               v.Str("end")));
        } else if (m == "item_action") {
            cs::ItemAction a;
            a.action = static_cast<uint8_t>(v.Num("action_u8"));
            a.cas_index = v.Num("cas_index_u32");
            a.has_flag = v.Flag("has_flag");
            a.flag = static_cast<uint8_t>(v.Num("flag_u8"));
            a.strings = TextList(v, "strings");
            CheckBuilt(v, cs::BuildItemAction(a));
        } else if (m == "statistics") {
            CheckBuilt(v, cs::BuildStatistics(static_cast<uint8_t>(v.Num("category_u8")), v.Str("begin"), v.Str("end")));
        } else if (m == "list_request") {
            CheckBuilt(v, cs::BuildListRequest());
        } else {
            Fail(v.Where(), "unknown message '" + m + "'");
        }
    } else if (kind == "relay_error") {
        cs::RelayError a;
        const bool ok = cs::ParseRelayError(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("body_id_u16", a.body_id, v.Num("body_id_u16"));
            v.SameNum("inner_opcode_u16", a.opcode, v.Num("inner_opcode_u16"));
        }
    } else if (kind == "chat_session") {
        cs::ChatSessionResult a;
        const bool ok = cs::ParseChatSessionResult(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("operation_u8", a.operation, v.Num("operation_u8"));
            v.SameNum("result_u8", a.result, v.Num("result_u8"));
            v.Same("has_tail", a.has_tail ? "1" : "0", v.Raw("has_tail"));
            v.SameNum("id1_u32", a.id1, v.Num("id1_u32"));
            v.SameNum("id2_u32", a.id2, v.Num("id2_u32"));
            v.Same("has_text", a.has_text ? "1" : "0", v.Raw("has_text"));
            v.SameBytes("text", Bytes(a.text.begin(), a.text.end()), v.Hex("text"));
        }
    } else if (kind == "gm_call_event") {
        cs::GmCallEvent a;
        const bool ok = cs::ParseGmCallEvent(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("event_u8", a.event, v.Num("event_u8"));
            v.SameNum("gmcall_id_u32", a.gmcall_id, v.Num("gmcall_id_u32"));
            v.Same("has_text", a.has_text ? "1" : "0", v.Raw("has_text"));
            v.SameBytes("text", Bytes(a.text.begin(), a.text.end()), v.Hex("text"));
        }
    } else if (kind == "item_update") {
        cs::ItemUpdate a;
        const bool ok = cs::ParseItemUpdate(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("code_u8", a.code, v.Num("code_u8"));
            v.SameNum("flag_u8", a.flag, v.Num("flag_u8"));
            v.Same("failed", a.failed ? "1" : "0", v.Raw("failed"));
            v.SameNum("cas_index_u32", a.cas_index, v.Num("cas_index_u32"));
            v.SameNum("category_u8", a.category, v.Num("category_u8"));
            v.Same("text1", a.text1, v.Str("text1"));
            v.Same("text2", a.text2, v.Str("text2"));
            v.SameBytes("row", a.row, v.Hex("row"));
        }
    } else if (kind == "raw_result") {
        const std::string m = v.Raw("message");
        cs::RawResult a;
        bool ok = false;
        if (m == "list") ok = cs::ParseListResult(Pkt(v), a, why);
        else if (m == "statistics") ok = cs::ParseStatisticsResult(Pkt(v), a, why);
        else if (m == "chat_log") ok = cs::ParseChatLogResult(Pkt(v), a, why);
        else if (m == "search") ok = cs::ParseSearchResult(Pkt(v), a, why);
        else if (m == "query_search") ok = cs::ParseQuerySearchResult(Pkt(v), a, why);
        else if (m == "char_lookup") ok = cs::ParseCharLookup(Pkt(v), a, why);
        else if (m == "char_lookup_flagged") ok = cs::ParseCharLookupFlagged(Pkt(v), a, why);
        else { Fail(v.Where(), "unknown message '" + m + "'"); return; }
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") v.SameBytes("body", a.body, v.Hex("body"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

void ModulePatchCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "request") {
        const std::string m = v.Raw("message");
        if (m == "versions") {
            CheckBuilt(v, mp::BuildModuleVersionListRequest());
        } else if (m == "prepare_patch") {
            CheckBuilt(v, mp::BuildPreparePatchRequest(static_cast<uint8_t>(v.Num("module_u8")),
                                                       static_cast<uint8_t>(v.Num("content_u8"))));
        } else if (m == "file_ack") {
            CheckBuilt(v, mp::BuildPatchFileAck(static_cast<uint8_t>(v.Num("status_u8"))));
        } else if (m == "upload") {
            const Bytes current = v.Hex("current");
            std::vector<mp::PatchUploadFile> files;
            const unsigned count = v.Dec("files");
            for (unsigned i = 0; i < count; ++i) {
                const std::string p = "f" + std::to_string(i) + "_";
                mp::PatchUploadFile f;
                f.name = v.Str(p + "name");
                f.directory = v.Str(p + "dir");
                f.compressed_size = v.Num(p + "size_u32");
                files.push_back(f);
            }
            if (current.size() < mp::kModuleVersionRecordSize) {
                // A short current record cannot be expressed in C++; the .NET port refuses it.
                CheckBuilt(v, silkroad::net::Packet{});
            } else {
                mp::ModuleVersionRecordRaw record{};
                std::copy(current.begin(), current.begin() + mp::kModuleVersionRecordSize, record.begin());
                CheckBuilt(v, mp::BuildPatchUpload(record, v.Str("description"), files));
            }
        } else {
            Fail(v.Where(), "unknown message '" + m + "'");
        }
    } else if (kind == "upload_ack") {
        mp::PatchUploadAckResult a;
        const bool ok = mp::ParsePatchUploadAck(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", a.result, v.Num("result_u8"));
            v.Same("started", a.started() ? "1" : "0", v.Raw("started"));
        }
    } else if (kind == "version_list") {
        mp::ModuleVersionListResult a;
        const bool ok = mp::ParseModuleVersionList(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", a.result, v.Num("result_u8"));
            v.Same("error", a.error() ? "1" : "0", v.Raw("error"));
            v.SameNum("modules", static_cast<unsigned>(a.modules.size()), v.Dec("modules"));
            for (size_t i = 0; i < a.modules.size() && i < v.Dec("modules"); ++i) {
                const std::string p = "m" + std::to_string(i) + "_";
                v.SameNum((p + "id_u8").c_str(), a.modules[i].module_id, v.Num(p + "id_u8"));
                v.SameNum((p + "version_u32").c_str(), a.modules[i].version, v.Num(p + "version_u32"));
                v.SameBytes((p + "name").c_str(), Bytes(a.modules[i].name.begin(), a.modules[i].name.end()),
                            v.Hex(p + "name"));
                if (v.Has(p + "raw")) {
                    v.SameBytes((p + "raw").c_str(),
                                Bytes(a.modules[i].raw.begin(), a.modules[i].raw.end()), v.Hex(p + "raw"));
                }
            }
        }
    } else if (kind == "prepare_patch") {
        mp::PreparePatchResult a;
        const bool ok = mp::ParsePreparePatchResult(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", a.result, v.Num("result_u8"));
            v.Same("failed", a.failed() ? "1" : "0", v.Raw("failed"));
            v.SameNum("error_code_u8", a.error_code, v.Num("error_code_u8"));
            v.SameNum("versions", static_cast<unsigned>(a.versions.size()), v.Dec("versions"));
            for (size_t i = 0; i < a.versions.size() && i < v.Dec("versions"); ++i) {
                const std::string p = "v" + std::to_string(i) + "_";
                v.SameNum((p + "id_u8").c_str(), a.versions[i].module_id, v.Num(p + "id_u8"));
                v.SameNum((p + "version_u32").c_str(), a.versions[i].version, v.Num(p + "version_u32"));
                v.SameBytes((p + "name").c_str(), Bytes(a.versions[i].name.begin(), a.versions[i].name.end()),
                            v.Hex(p + "name"));
            }
            v.SameNum("files", static_cast<unsigned>(a.files.size()), v.Dec("files"));
            for (size_t i = 0; i < a.files.size() && i < v.Dec("files"); ++i) {
                const std::string p = "f" + std::to_string(i) + "_";
                v.SameNum((p + "file_id_u32").c_str(), a.files[i].file_id, v.Num(p + "file_id_u32"));
                v.SameBytes((p + "name").c_str(), Bytes(a.files[i].name.begin(), a.files[i].name.end()),
                            v.Hex(p + "name"));
                v.SameBytes((p + "directory").c_str(),
                            Bytes(a.files[i].directory.begin(), a.files[i].directory.end()),
                            v.Hex(p + "directory"));
            }
        }
    } else if (kind == "progress") {
        mp::PatchProgressResult a;
        const bool ok = mp::ParsePatchProgress(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("flags_u8", a.flags, v.Num("flags_u8"));
            v.SameNum("relay_phase_u8", a.relay_phase, v.Num("relay_phase_u8"));
            v.SameNum("relay_done_u16", a.relay_done, v.Num("relay_done_u16"));
            v.SameNum("relay_total_u16", a.relay_total, v.Num("relay_total_u16"));
            v.SameNum("db_phase_u8", a.db_phase, v.Num("db_phase_u8"));
            v.SameNum("db_percent_u8", a.db_percent, v.Num("db_percent_u8"));
        }
    } else if (kind == "result_push") {
        mp::PatchResultPush a;
        const bool ok = mp::ParsePatchResult(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("status_u8", a.status, v.Num("status_u8"));
            v.SameNum("reason_u8", a.reason, v.Num("reason_u8"));
            v.Same("success", a.success() ? "1" : "0", v.Raw("success"));
        }
    } else if (kind == "file_request") {
        mp::PatchFileRequestResult a;
        const bool ok = mp::ParsePatchFileRequest(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("file_id_u32", a.file_id, v.Num("file_id_u32"));
            v.SameNum("offset_u32", a.offset, v.Num("offset_u32"));
        }
    } else if (kind == "framework_1004") {
        mp::Framework1004Result a;
        const bool ok = mp::ParseFramework1004(Pkt(v), a, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("a_u32", a.a, v.Num("a_u32"));
            v.SameNum("b_u32", a.b, v.Num("b_u32"));
        }
    } else if (kind == "text") {
        const std::string name = v.Raw("name");
        const uint8_t value = static_cast<uint8_t>(v.Num("value_u8"));
        if (name == "prepare_error") {
            v.Same("text", mp::PrepareErrorText(value), v.Str("text"));
        } else if (name == "patch_reason") {
            v.Same("text", mp::PatchReasonText(value), v.Str("text"));
        } else {
            Fail(v.Where(), "unknown text name '" + name + "'");
        }
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

void SrNoticeCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    if (kind == "request") {
        const std::string m = v.Raw("message");
        if (m == "send_notice") CheckBuilt(v, silkroad::smc::sr_notice::BuildSendNotice(v.Str("text")));
        else Fail(v.Where(), "unknown message '" + m + "'");
    } else if (kind == "send_result") {
        silkroad::smc::sr_notice::SendNoticeResult r;
        std::string why;
        const bool ok = silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("shard_u16", r.shard_id, v.Num("shard_u16"));
            v.SameBytes("text", Bytes(r.text.begin(), r.text.end()), v.Hex("text"));
        }
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "inner_send_notice") value = silkroad::smc::sr_notice::kInnerSendNotice;
        else if (name == "send_notice_result") value = silkroad::smc::sr_notice::kOpSendNoticeResult;
        else if (name == "max_notice_bytes") value = static_cast<unsigned>(silkroad::smc::sr_notice::kMaxNoticeBytes);
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

void NoticeCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    if (kind == "request") {
        const std::string m = v.Raw("message");
        if (m == "add") {
            CheckBuilt(v, silkroad::smc::notice::BuildAddNotice(static_cast<uint8_t>(v.Num("content_id_u8")), v.Str("subject"),
                                                     v.Str("text")));
        } else if (m == "edit") {
            CheckBuilt(v, silkroad::smc::notice::BuildEditNotice(v.Num("id_u32"), v.Str("subject"), v.Str("text")));
        } else if (m == "delete") {
            CheckBuilt(v, silkroad::smc::notice::BuildDeleteNotice(v.Num("id_u32")));
        } else if (m == "list") {
            CheckBuilt(v, silkroad::smc::notice::BuildListNotices(static_cast<uint8_t>(v.Num("content_id_u8"))));
        } else {
            Fail(v.Where(), "unknown message '" + m + "'");
        }
    } else if (kind == "list_result") {
        silkroad::smc::notice::NoticeListResult r;
        std::string why;
        const bool ok = silkroad::smc::notice::ParseNoticeList(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("rows", static_cast<unsigned>(r.articles.size()), v.Dec("rows"));
            for (size_t i = 0; i < r.articles.size() && i < v.Dec("rows"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::notice::NoticeArticle &a = r.articles[i];
                v.SameNum((p + "id_u32").c_str(), a.id, v.Num(p + "id_u32"));
                v.SameNum((p + "flag_u8").c_str(), a.flag, v.Num(p + "flag_u8"));
                v.SameBytes((p + "subject").c_str(), Bytes(a.subject.begin(), a.subject.end()), v.Hex(p + "subject"));
                v.SameBytes((p + "text").c_str(), Bytes(a.text.begin(), a.text.end()), v.Hex(p + "text"));
                v.SameBytes((p + "editdate").c_str(), Bytes(a.edit_date, a.edit_date + 16), v.Hex(p + "editdate"));
            }
        }
    } else if (kind == "write_result") {
        silkroad::smc::notice::NoticeWriteResult r;
        std::string why;
        const std::string m = v.Raw("message");
        bool ok = false;
        if (m == "add") ok = silkroad::smc::notice::ParseAddNoticeResult(Pkt(v), r, why);
        else if (m == "edit") ok = silkroad::smc::notice::ParseEditNoticeResult(Pkt(v), r, why);
        else if (m == "delete") ok = silkroad::smc::notice::ParseDeleteNoticeResult(Pkt(v), r, why);
        else Fail(v.Where(), "unknown message '" + m + "'");
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.Same("has_result", r.has_result ? "1" : "0", v.Raw("has_result"));
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
        }
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "notice_list") value = silkroad::smc::notice::kOpNoticeList;
        else if (name == "add_result") value = silkroad::smc::notice::kOpAddResult;
        else if (name == "delete_answer") value = silkroad::smc::notice::kOpDeleteAnswer;
        else if (name == "edit_answer") value = silkroad::smc::notice::kOpEditAnswer;
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

std::string LogTimeText(const silkroad::smc::concurrent_user_log::LogTime &t) {
    return std::to_string(t.year) + "," + std::to_string(t.month) + "," + std::to_string(t.day) + "," + std::to_string(t.hour) +
           "," + std::to_string(t.minute) + "," + std::to_string(t.second) + "," + std::to_string(t.fraction);
}

void ConcurrentUserLogCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    if (kind == "request") {
        CheckBuilt(v, silkroad::smc::concurrent_user_log::BuildGetConcurrentUserLog(static_cast<uint16_t>(v.Num("shard_u16")),
                                                                          static_cast<uint8_t>(v.Num("period_u8")),
                                                                          v.Str("begin"), v.Str("end")));
    } else if (kind == "log_result") {
        silkroad::smc::concurrent_user_log::GetConcurrentUserLogResult r;
        std::string why;
        const bool ok = silkroad::smc::concurrent_user_log::ParseGetConcurrentUserLog(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("header_u16", r.shard_id, v.Num("header_u16"));
            v.SameNum("records", static_cast<unsigned>(r.records.size()), v.Dec("records"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("records"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                v.Same((p + "begin").c_str(), LogTimeText(r.records[i].begin), v.Raw(p + "begin"));
                v.Same((p + "end").c_str(), LogTimeText(r.records[i].end), v.Raw(p + "end"));
                v.SameNum((p + "shard_u16").c_str(), r.records[i].shard_id, v.Num(p + "shard_u16"));
                v.SameNum((p + "users_u32").c_str(), r.records[i].users, v.Num(p + "users_u32"));
            }
        }
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "log_result") value = silkroad::smc::concurrent_user_log::kOpLogResult;
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

std::array<uint8_t, 16> DateField(const View &v, const std::string &key) {
    const Bytes b = v.Hex(key);
    std::array<uint8_t, 16> date{};
    if (b.size() != 16) {
        Fail(v.Where(), "'" + key + "' must be 16 bytes");
        return date;
    }
    std::copy(b.begin(), b.end(), date.begin());
    return date;
}

void SrUserPunishmentCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    if (kind == "change") {
        silkroad::smc::sr_user_punishment::PunishmentChange change;
        change.job = static_cast<uint8_t>(v.Num("job_u8"));
        change.serial_no = v.Num("serial_u32");
        change.user_jid = v.Num("jid_u32");
        change.block_type = static_cast<uint8_t>(v.Num("block_u8"));
        change.executor = v.Str("executor");
        change.shard_id = static_cast<uint16_t>(v.Num("shard_u16"));
        change.text1 = v.Str("text1");
        change.text2 = v.Str("text2");
        change.text3 = v.Str("text3");
        change.text4 = v.Str("text4");
        change.text5 = v.Str("text5");
        for (size_t i = 0; i < change.dates.size(); ++i) {
            change.dates[i] = DateField(v, "date" + std::to_string(i + 1));
        }
        CheckBuilt(v, silkroad::smc::sr_user_punishment::BuildPunishmentChange(change));
    } else if (kind == "query") {
        CheckBuilt(v, silkroad::smc::sr_user_punishment::BuildPunishmentQuery(v.Str("user_id")));
    } else if (kind == "user_list_query") {
        CheckBuilt(v, silkroad::smc::sr_user_punishment::BuildUserListQuery(static_cast<uint8_t>(v.Num("flag_u8")),
                                                                  v.Str("query")));
    } else if (kind == "massive") {
        silkroad::net::Packet inner;
        inner.opcode = static_cast<uint16_t>(v.Num("inner_opcode_u16"));
        if (v.Has("inner_body")) {
            inner.body = v.Hex("inner_body");
        } else {
            inner.body.assign(static_cast<size_t>(v.Dec("size")), static_cast<uint8_t>(v.Num("fill_u8")));
        }
        const std::vector<silkroad::net::Packet> frames = silkroad::smc::sr_user_punishment::MassiveFrames(inner);
        v.SameNum("frames", static_cast<unsigned>(frames.size()), v.Dec("frames"));
        for (size_t i = 0; i < frames.size() && i < v.Dec("frames"); ++i) {
            const std::string p = "f" + std::to_string(i) + "_";
            v.SameNum((p + "opcode_u16").c_str(), frames[i].opcode, v.Num(p + "opcode_u16"));
            v.SameBytes((p + "body").c_str(), frames[i].body, v.Hex(p + "body"));
        }
    } else if (kind == "punishment_list") {
        silkroad::smc::sr_user_punishment::PunishmentListResult r;
        std::string why;
        const bool ok = silkroad::smc::sr_user_punishment::ParsePunishmentList(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("user_jid_u32", r.user_jid, v.Num("user_jid_u32"));
            for (size_t i = 0; i < r.text.size(); ++i) {
                const std::string p = "text" + std::to_string(i + 1);
                v.SameBytes(p.c_str(), Bytes(r.text[i].begin(), r.text[i].end()), v.Hex(p));
            }
            v.SameNum("records", static_cast<unsigned>(r.records.size()), v.Dec("records"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("records"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::sr_user_punishment::PunishmentRecord &rec = r.records[i];
                v.SameNum((p + "status_u8").c_str(), rec.status, v.Num(p + "status_u8"));
                v.SameNum((p + "serial_u32").c_str(), rec.serial_no, v.Num(p + "serial_u32"));
                v.SameNum((p + "jid_u32").c_str(), rec.user_jid, v.Num(p + "jid_u32"));
                v.SameNum((p + "block_u8").c_str(), rec.block_type, v.Num(p + "block_u8"));
                v.SameBytes((p + "executor").c_str(), Bytes(rec.executor.begin(), rec.executor.end()),
                            v.Hex(p + "executor"));
                v.SameNum((p + "shard_u16").c_str(), rec.shard_id, v.Num(p + "shard_u16"));
                v.SameBytes((p + "char_name").c_str(), Bytes(rec.char_name.begin(), rec.char_name.end()),
                            v.Hex(p + "char_name"));
                v.SameBytes((p + "char_info").c_str(), Bytes(rec.char_info.begin(), rec.char_info.end()),
                            v.Hex(p + "char_info"));
                v.SameBytes((p + "pos_info").c_str(), Bytes(rec.pos_info.begin(), rec.pos_info.end()),
                            v.Hex(p + "pos_info"));
                v.SameBytes((p + "guide").c_str(), Bytes(rec.guide.begin(), rec.guide.end()), v.Hex(p + "guide"));
                v.SameBytes((p + "description").c_str(), Bytes(rec.description.begin(), rec.description.end()),
                            v.Hex(p + "description"));
                for (size_t d = 0; d < rec.dates.size(); ++d) {
                    const std::string key = p + "date" + std::to_string(d + 1);
                    v.SameBytes(key.c_str(), Bytes(rec.dates[d].begin(), rec.dates[d].end()), v.Hex(key));
                }
                v.SameBytes((p + "raw").c_str(), rec.raw, v.Hex(p + "raw"));
            }
        }
    } else if (kind == "punishment_result") {
        silkroad::smc::sr_user_punishment::PunishmentResult r;
        std::string why;
        const bool ok = silkroad::smc::sr_user_punishment::ParsePunishmentResult(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("a_u8", r.a, v.Num("a_u8"));
            v.SameNum("b_u8", r.b, v.Num("b_u8"));
            v.Same("has_reason", r.has_reason ? "1" : "0", v.Raw("has_reason"));
            v.SameNum("reason_u8", r.reason, v.Num("reason_u8"));
        }
    } else if (kind == "user_list_page") {
        silkroad::smc::sr_user_punishment::PunishmentUserListResult r;
        std::string why;
        const bool ok = silkroad::smc::sr_user_punishment::ParseUserListPage(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("status_u8", r.status, v.Num("status_u8"));
            v.SameNum("rows", static_cast<unsigned>(r.rows.size()), v.Dec("rows"));
            for (size_t i = 0; i < r.rows.size() && i < v.Dec("rows"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::sr_user_punishment::UserListRow &row = r.rows[i];
                const std::string expectedId = v.Str(p + "user_id");
                v.SameBytes((p + "user_id").c_str(), Bytes(row.user_id.begin(), row.user_id.end()),
                            Bytes(expectedId.begin(), expectedId.end()));
                v.SameNum((p + "block_u8").c_str(), row.block_state, v.Num(p + "block_u8"));
                v.SameBytes((p + "raw").c_str(), row.raw, v.Hex(p + "raw"));
            }
        }
    } else if (kind == "date16") {
        const std::array<uint8_t, 16> date = silkroad::smc::sr_user_punishment::MakeDate16(
            static_cast<uint16_t>(v.Num("year_u16")), static_cast<uint16_t>(v.Num("month_u16")),
            static_cast<uint16_t>(v.Num("day_u16")), static_cast<uint16_t>(v.Num("hour_u16")),
            static_cast<uint16_t>(v.Num("minute_u16")), static_cast<uint16_t>(v.Num("second_u16")));
        v.SameBytes("body", Bytes(date.begin(), date.end()), v.Hex("body"));
    } else if (kind == "lift") {
        silkroad::smc::sr_user_punishment::PunishmentRecord rec;
        rec.serial_no = v.Num("serial_u32");
        rec.user_jid = v.Num("jid_u32");
        rec.block_type = static_cast<uint8_t>(v.Num("block_u8"));
        rec.executor = v.Str("executor");
        rec.shard_id = static_cast<uint16_t>(v.Num("shard_u16"));
        rec.char_name = v.Str("char_name");
        rec.char_info = v.Str("char_info");
        rec.pos_info = v.Str("pos_info");
        rec.guide = v.Str("guide");
        rec.description = v.Str("description");
        for (size_t i = 0; i < rec.dates.size(); ++i) {
            rec.dates[i] = DateField(v, "date" + std::to_string(i + 1));
        }
        const std::array<uint8_t, 16> now = DateField(v, "now");
        CheckBuilt(v, silkroad::smc::sr_user_punishment::BuildPunishmentChange(
                          silkroad::smc::sr_user_punishment::BuildLiftChange(rec, now)));
    } else if (kind == "user_list_json") {
        silkroad::smc::sr_user_punishment::PunishmentUserListResult r;
        r.status = static_cast<uint8_t>(v.Num("status_u8"));
        const unsigned rows = static_cast<unsigned>(v.Dec("rows"));
        for (unsigned i = 0; i < rows; ++i) {
            silkroad::smc::sr_user_punishment::UserListRow row;
            const std::string p = "r" + std::to_string(i) + "_";
            row.user_id = v.Str(p + "user_id");
            row.block_state = static_cast<uint8_t>(v.Num(p + "block_u8"));
            row.raw = v.Hex(p + "raw");
            r.rows.push_back(row);
        }
        v.Same("json", silkroad::smc::sr_user_punishment::UserListJson(r), v.Raw("json"));
    } else if (kind == "reason_text") {
        const std::string text = silkroad::smc::sr_user_punishment::PunishmentReasonText(static_cast<uint8_t>(v.Num("reason_u8")));
        v.Same("text", text.empty() ? "-" : text, v.Raw("text"));
    } else if (kind == "job_text") {
        const std::string text = silkroad::smc::sr_user_punishment::PunishmentJobText(static_cast<uint8_t>(v.Num("job_u8")));
        v.Same("text", text.empty() ? "-" : text, v.Raw("text"));
    } else if (kind == "status_text") {
        const std::string text = silkroad::smc::sr_user_punishment::PunishmentStatusText(static_cast<uint8_t>(v.Num("status_u8")));
        v.Same("text", text.empty() ? "-" : text, v.Raw("text"));
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "inner_punishment_change") value = silkroad::smc::sr_user_punishment::kInnerPunishmentChange;
        else if (name == "punishment_query") value = silkroad::smc::sr_user_punishment::kOpPunishmentQuery;
        else if (name == "user_list_query_op") value = silkroad::smc::sr_user_punishment::kOpUserListQuery;
        else if (name == "punishment_list") value = silkroad::smc::sr_user_punishment::kOpPunishmentList;
        else if (name == "punishment_result") value = silkroad::smc::sr_user_punishment::kOpPunishmentResult;
        else if (name == "user_list_page") value = silkroad::smc::sr_user_punishment::kOpUserListPage;
        else if (name == "list_ok") value = silkroad::smc::sr_user_punishment::kPunishmentListOk;
        else if (name == "no_user_jid") value = silkroad::smc::sr_user_punishment::kPunishmentNoUserJid;
        else if (name == "job_done") value = silkroad::smc::sr_user_punishment::kPunishmentJobDone;
        else if (name == "job_register") value = silkroad::smc::sr_user_punishment::kPunishmentJobRegister;
        else if (name == "job_update") value = silkroad::smc::sr_user_punishment::kPunishmentJobUpdate;
        else if (name == "page_check") value = silkroad::smc::sr_user_punishment::kUserListPageCheck;
        else if (name == "record_bytes") value = static_cast<unsigned>(silkroad::smc::sr_user_punishment::kPunishmentRecordBytes);
        else if (name == "user_list_record_bytes") value = static_cast<unsigned>(silkroad::smc::sr_user_punishment::kUserListRecordBytes);
        else if (name == "max_user_id_bytes") value = static_cast<unsigned>(silkroad::smc::sr_user_punishment::kMaxUserIdBytes);
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

uint32_t FloatBits(float f) {
    uint32_t bits = 0;
    std::memcpy(&bits, &f, sizeof(bits));
    return bits;
}

// A decimal u64 field (serial numbers, gold, union values).
uint64_t DecU64(const View &v, const std::string &key) {
    return std::strtoull(v.Raw(key).c_str(), nullptr, 10);
}

void SrUserLogCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "cash_query") {
        CheckBuilt(v, silkroad::smc::sr_user_log::BuildCashLogQuery(v.Str("text1"), v.Str("text2"), v.Str("text3")));
    } else if (kind == "game_query") {
        silkroad::smc::sr_user_log::GameLogQuery q;
        q.selector_a = static_cast<uint8_t>(v.Num("selector_a_u8"));
        q.selector_b = static_cast<uint8_t>(v.Num("selector_b_u8"));
        q.text1 = v.Str("text1");
        q.text2 = v.Str("text2");
        q.text3 = v.Str("text3");
        q.text4 = v.Str("text4");
        q.has_marker = v.Flag("has_marker");
        q.has_limit = v.Flag("has_limit");
        q.limit = v.Num("limit_u32");
        CheckBuilt(v, silkroad::smc::sr_user_log::BuildGameLogQuery(q));
    } else if (kind == "event_query") {
        CheckBuilt(v, silkroad::smc::sr_user_log::BuildServerEventLogQuery(
                          v.Num("field1_u32"), v.Num("field2_u32"), static_cast<uint8_t>(v.Num("field3_u8")),
                          v.Str("text1"), v.Str("text2")));
    } else if (kind == "siege_query") {
        CheckBuilt(v, silkroad::smc::sr_user_log::BuildSiegeLogQuery(v.Num("fortress_u32"),
                                                           static_cast<uint8_t>(v.Num("category_u8")),
                                                           v.Str("from"), v.Str("to")));
    } else if (kind == "smlog_query") {
        CheckBuilt(v, silkroad::smc::sr_user_log::BuildSmLogQuery(v.Str("user_id"), static_cast<uint8_t>(v.Num("category_u8")),
                                                        v.Str("begin"), v.Str("end")));
    } else if (kind == "cash_log") {
        silkroad::smc::sr_user_log::CashLogResult r;
        const bool ok = silkroad::smc::sr_user_log::ParseCashLog(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("records", static_cast<unsigned>(r.records.size()), v.Dec("records"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("records"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                for (size_t d = 0; d < 5; ++d) {
                    const std::string k = p + "date" + std::to_string(d + 1) + "_u16";
                    v.SameNum(k.c_str(), r.records[i].date[d], v.Num(k));
                }
                v.SameBytes((p + "raw").c_str(), r.records[i].raw, v.Hex(p + "raw"));
            }
        }
    } else if (kind == "game_log") {
        silkroad::smc::sr_user_log::GameLogResult r;
        const bool ok = silkroad::smc::sr_user_log::ParseGameLog(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("extra_u8", r.extra, v.Num("extra_u8"));
            v.SameNum("type_u8", r.type, v.Num("type_u8"));
            v.SameNum("unused_u8", r.unused, v.Num("unused_u8"));
            v.SameNum("count_u16", r.count, v.Num("count_u16"));
            v.SameNum("records", static_cast<unsigned>(r.records.size()), v.Dec("records"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("records"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::sr_user_log::GameLogRecord &rec = r.records[i];
                v.SameNum((p + "type_u8").c_str(), rec.type, v.Num(p + "type_u8"));
                v.SameBytes((p + "head").c_str(), rec.head, v.Hex(p + "head"));
                v.SameBytes((p + "text1").c_str(), Bytes(rec.text1.begin(), rec.text1.end()), v.Hex(p + "text1"));
                v.SameBytes((p + "text2").c_str(), Bytes(rec.text2.begin(), rec.text2.end()), v.Hex(p + "text2"));
                v.SameBytes((p + "tail").c_str(), rec.tail, v.Hex(p + "tail"));
            }
            v.Same("has_tail", r.has_tail ? "1" : "0", v.Raw("has_tail"));
            v.SameBytes("tail", Bytes(r.tail.begin(), r.tail.end()), v.Hex("tail"));
        }
    } else if (kind == "event_log") {
        silkroad::smc::sr_user_log::ServerEventLogResult r;
        const bool ok = silkroad::smc::sr_user_log::ParseServerEventLog(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("extra_u8", r.extra, v.Num("extra_u8"));
            v.SameNum("count_u8", r.count, v.Num("count_u8"));
            v.SameNum("records", static_cast<unsigned>(r.records.size()), v.Dec("records"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("records"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::sr_user_log::ServerEventLogRecord &rec = r.records[i];
                v.SameNum((p + "id_u32").c_str(), rec.id, v.Num(p + "id_u32"));
                v.SameBytes((p + "data").c_str(), rec.data, v.Hex(p + "data"));
                v.SameNum((p + "server_event_id_u32").c_str(), rec.server_event_id,
                          v.Num(p + "server_event_id_u32"));
                v.SameNum((p + "log_type_u8").c_str(), rec.log_type, v.Num(p + "log_type_u8"));
                v.SameBytes((p + "text").c_str(), Bytes(rec.text.begin(), rec.text.end()), v.Hex(p + "text"));
            }
            v.Same("has_tail", r.has_tail ? "1" : "0", v.Raw("has_tail"));
            v.SameBytes("tail", Bytes(r.tail.begin(), r.tail.end()), v.Hex("tail"));
        }
    } else if (kind == "siege_log") {
        silkroad::smc::sr_user_log::SiegeLogResult r;
        const bool ok = silkroad::smc::sr_user_log::ParseSiegeLog(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("extra_u8", r.extra, v.Num("extra_u8"));
            v.SameNum("count_u16", r.count, v.Num("count_u16"));
            v.SameNum("records", static_cast<unsigned>(r.records.size()), v.Dec("records"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("records"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::sr_user_log::SiegeLogRecord &rec = r.records[i];
                v.SameNum((p + "fortress_u32").c_str(), rec.fortress_id, v.Num(p + "fortress_u32"));
                v.SameBytes((p + "data").c_str(), rec.data, v.Hex(p + "data"));
                v.SameNum((p + "event_u8").c_str(), rec.event, v.Num(p + "event_u8"));
                v.SameNum((p + "char_u32").c_str(), rec.char_id, v.Num(p + "char_u32"));
                v.SameNum((p + "data1_u32").c_str(), rec.data1, v.Num(p + "data1_u32"));
                v.SameNum((p + "data2_u32").c_str(), rec.data2, v.Num(p + "data2_u32"));
                v.SameBytes((p + "text").c_str(), Bytes(rec.text.begin(), rec.text.end()), v.Hex(p + "text"));
            }
            v.Same("has_tail", r.has_tail ? "1" : "0", v.Raw("has_tail"));
            v.SameBytes("tail", Bytes(r.tail.begin(), r.tail.end()), v.Hex("tail"));
        }
    } else if (kind == "smlog") {
        silkroad::smc::sr_user_log::SmLogResult r;
        const bool ok = silkroad::smc::sr_user_log::ParseSmLog(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("records", static_cast<unsigned>(r.records.size()), v.Dec("records"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("records"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::sr_user_log::SmLogRecord &rec = r.records[i];
                v.SameNum((p + "category_u8").c_str(), rec.category, v.Num(p + "category_u8"));
                v.SameBytes((p + "user_id").c_str(), Bytes(rec.user_id.begin(), rec.user_id.end()),
                            v.Hex(p + "user_id"));
                v.SameBytes((p + "text").c_str(), Bytes(rec.text.begin(), rec.text.end()), v.Hex(p + "text"));
                v.SameNum((p + "year_u16").c_str(), rec.time.year, v.Num(p + "year_u16"));
                v.SameNum((p + "month_u16").c_str(), rec.time.month, v.Num(p + "month_u16"));
                v.SameNum((p + "day_u16").c_str(), rec.time.day, v.Num(p + "day_u16"));
                v.SameNum((p + "hour_u16").c_str(), rec.time.hour, v.Num(p + "hour_u16"));
                v.SameNum((p + "minute_u16").c_str(), rec.time.minute, v.Num(p + "minute_u16"));
                v.SameNum((p + "second_u16").c_str(), rec.time.second, v.Num(p + "second_u16"));
                v.SameNum((p + "fraction_ns_u32").c_str(), rec.time.fraction_ns, v.Num(p + "fraction_ns_u32"));
                v.SameBytes((p + "raw").c_str(), rec.raw, v.Hex(p + "raw"));
            }
        }
    } else if (kind == "relay_error") {
        silkroad::smc::sr_user_log::RelayError r;
        const bool ok = silkroad::smc::sr_user_log::ParseRelayError(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("body_id_u16", r.body_id, v.Num("body_id_u16"));
            v.SameNum("inner_opcode_u16", r.opcode, v.Num("inner_opcode_u16"));
        }
    } else if (kind == "char_event") {
        silkroad::smc::sr_user_log::GameLogRecord rec;
        rec.type = static_cast<uint8_t>(v.Num("type_u8"));
        rec.head = v.Hex("head");
        silkroad::smc::sr_user_log::CharEventFields f;
        const bool ok = silkroad::smc::sr_user_log::DecodeCharEvent(rec, f);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("year_u16", f.time.year, v.Num("year_u16"));
            v.SameNum("month_u16", f.time.month, v.Num("month_u16"));
            v.SameNum("day_u16", f.time.day, v.Num("day_u16"));
            v.SameNum("hour_u16", f.time.hour, v.Num("hour_u16"));
            v.SameNum("minute_u16", f.time.minute, v.Num("minute_u16"));
            v.SameNum("second_u16", f.time.second, v.Num("second_u16"));
            v.SameNum("fraction_ns_u32", f.time.fraction_ns, v.Num("fraction_ns_u32"));
            v.SameNum("event_u8", f.event_id, v.Num("event_u8"));
            v.SameNum("data1_u32", f.data1, v.Num("data1_u32"));
            v.SameNum("data2_u32", f.data2, v.Num("data2_u32"));
        }
    } else if (kind == "item_event") {
        silkroad::smc::sr_user_log::GameLogRecord rec;
        rec.type = static_cast<uint8_t>(v.Num("type_u8"));
        rec.head = v.Hex("head");
        rec.tail = v.Hex("tail");
        silkroad::smc::sr_user_log::ItemEventFields f;
        const bool ok = silkroad::smc::sr_user_log::DecodeItemEvent(rec, f);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.Same("serial", std::to_string(f.serial), v.Raw("serial"));
            v.SameNum("year_u16", f.time.year, v.Num("year_u16"));
            v.SameNum("month_u16", f.time.month, v.Num("month_u16"));
            v.SameNum("day_u16", f.time.day, v.Num("day_u16"));
            v.SameNum("hour_u16", f.time.hour, v.Num("hour_u16"));
            v.SameNum("minute_u16", f.time.minute, v.Num("minute_u16"));
            v.SameNum("second_u16", f.time.second, v.Num("second_u16"));
            v.SameNum("fraction_ns_u32", f.time.fraction_ns, v.Num("fraction_ns_u32"));
            v.SameNum("item_ref_u32", f.item_ref_id, v.Num("item_ref_u32"));
            v.SameNum("data_u32", f.data, v.Num("data_u32"));
            v.SameNum("target_u8", f.target_storage, v.Num("target_u8"));
            v.SameNum("operation_u8", f.operation, v.Num("operation_u8"));
            v.SameNum("slot_from_u8", f.slot_from, v.Num("slot_from_u8"));
            v.SameNum("slot_to_u8", f.slot_to, v.Num("slot_to_u8"));
            v.Same("gold", std::to_string(f.gold), v.Raw("gold"));
        }
    } else if (kind == "log_timestamp") {
        const silkroad::smc::sr_user_log::LogTimestamp t =
            silkroad::smc::sr_user_log::DecodeLogTimestamp(v.Hex("bytes"), static_cast<size_t>(v.Num("offset_u32")));
        v.SameNum("year_u16", t.year, v.Num("year_u16"));
        v.SameNum("month_u16", t.month, v.Num("month_u16"));
        v.SameNum("day_u16", t.day, v.Num("day_u16"));
        v.SameNum("hour_u16", t.hour, v.Num("hour_u16"));
        v.SameNum("minute_u16", t.minute, v.Num("minute_u16"));
        v.SameNum("second_u16", t.second, v.Num("second_u16"));
        v.SameNum("fraction_ns_u32", t.fraction_ns, v.Num("fraction_ns_u32"));
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "inner_cash_log") value = silkroad::smc::sr_user_log::kInnerCashLog;
        else if (name == "inner_game_log") value = silkroad::smc::sr_user_log::kInnerGameLog;
        else if (name == "inner_server_event_log") value = silkroad::smc::sr_user_log::kInnerServerEventLog;
        else if (name == "inner_siege_log") value = silkroad::smc::sr_user_log::kInnerSiegeLog;
        else if (name == "sm_log") value = silkroad::smc::sr_user_log::kOpSmLog;
        else if (name == "game_log_answer") value = silkroad::smc::sr_user_log::kOpGameLogAnswer;
        else if (name == "cash_log_answer") value = silkroad::smc::sr_user_log::kOpCashLogAnswer;
        else if (name == "server_event_log_answer") value = silkroad::smc::sr_user_log::kOpServerEventLogAnswer;
        else if (name == "siege_log_answer") value = silkroad::smc::sr_user_log::kOpSiegeLogAnswer;
        else if (name == "sm_log_answer") value = silkroad::smc::sr_user_log::kOpSmLogAnswer;
        else if (name == "relay_error") value = silkroad::smc::sr_user_log::kOpRelayError;
        else if (name == "query_failed") value = silkroad::smc::sr_user_log::kQueryFailed;
        else if (name == "cash_record_bytes") value = static_cast<unsigned>(silkroad::smc::sr_user_log::kCashRecordBytes);
        else if (name == "sm_log_record_bytes") value = static_cast<unsigned>(silkroad::smc::sr_user_log::kSmLogRecordBytes);
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

void SrUserDataCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "history") {
        CheckBuilt(v, silkroad::smc::sr_user_data::BuildHistoryBySerial(v.Str("serial")));
    } else if (kind == "detail") {
        CheckBuilt(v, silkroad::smc::sr_user_data::BuildCharDetail(static_cast<uint8_t>(v.Num("page_u8")),
                                                        v.Str("name"), v.Num("extra_u32")));
    } else if (kind == "nick") {
        CheckBuilt(v, silkroad::smc::sr_user_data::BuildNickSearch(static_cast<uint8_t>(v.Num("mode_u8")),
                                                         v.Str("nickname")));
    } else if (kind == "siege_search") {
        CheckBuilt(v, silkroad::smc::sr_user_data::BuildSiegeSearch(v.Num("fortress_id_u32")));
    } else if (kind == "refresh") {
        CheckBuilt(v, silkroad::smc::sr_user_data::BuildTwoKeyRefresh(static_cast<uint8_t>(v.Num("first_u8")),
                                                                      static_cast<uint8_t>(v.Num("second_u8"))));
    } else if (kind == "page_data") {
        silkroad::smc::sr_user_data::PageDataResult r;
        const bool ok = silkroad::smc::sr_user_data::ParsePageData(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.Same("failed", r.failed ? "1" : "0", v.Raw("failed"));
            v.SameNum("error_u8", r.error_code, v.Num("error_u8"));
            v.SameNum("page_u8", r.page, v.Num("page_u8"));
            v.Same("has_user_page", r.has_user_page ? "1" : "0", v.Raw("has_user_page"));
            if (r.has_user_page) {
                const silkroad::smc::sr_user_data::UserPage &u = r.user;
                v.SameNum("a_u8", u.a, v.Num("a_u8"));
                v.SameBytes("ref_code", Bytes(u.ref_code.begin(), u.ref_code.end()), v.Hex("ref_code"));
                v.SameBytes("b", Bytes(u.b.begin(), u.b.end()), v.Hex("b"));
                v.SameNum("level_u8", u.level, v.Num("level_u8"));
                v.SameNum("max_level_u8", u.max_level, v.Num("max_level_u8"));
                v.Same("exp", std::to_string(u.exp), v.Raw("exp"));
                v.SameNum("skill_exp_u32", u.skill_exp, v.Num("skill_exp_u32"));
                v.SameNum("strength_u16", u.strength, v.Num("strength_u16"));
                v.SameNum("intellect_u16", u.intellect, v.Num("intellect_u16"));
                v.Same("gold", std::to_string(u.gold), v.Raw("gold"));
                v.SameNum("skill_points_u32", u.skill_points, v.Num("skill_points_u32"));
                v.SameNum("j_u16", u.j, v.Num("j_u16"));
                v.SameNum("hwan_count_u8", u.hwan_count, v.Num("hwan_count_u8"));
                v.SameNum("hp_u32", u.hp, v.Num("hp_u32"));
                v.SameNum("mp_u32", u.mp, v.Num("mp_u32"));
                v.SameBytes("region_name", Bytes(u.region_name.begin(), u.region_name.end()), v.Hex("region_name"));
                v.SameNum("region_u16", u.region, v.Num("region_u16"));
                v.SameNum("pos_x_bits_u32", FloatBits(u.pos_x), v.Num("pos_x_bits_u32"));
                v.SameNum("pos_y_bits_u32", FloatBits(u.pos_y), v.Num("pos_y_bits_u32"));
                v.SameNum("pos_z_bits_u32", FloatBits(u.pos_z), v.Num("pos_z_bits_u32"));
                v.SameNum("s_u8", u.s, v.Num("s_u8"));
                v.SameNum("t_u16", u.t, v.Num("t_u16"));
                v.SameNum("u_u32", u.u, v.Num("u_u32"));
                v.SameBytes("last_logout", Bytes(u.last_logout.begin(), u.last_logout.end()), v.Hex("last_logout"));
                v.SameBytes("w", Bytes(u.w.begin(), u.w.end()), v.Hex("w"));
                v.SameBytes("x", Bytes(u.x.begin(), u.x.end()), v.Hex("x"));
                v.SameNum("y_u8", u.y, v.Num("y_u8"));
                v.SameNum("z_u8", u.z, v.Num("z_u8"));
                v.SameNum("aa_u32", u.aa, v.Num("aa_u32"));
                v.SameNum("ab_u32", u.ab, v.Num("ab_u32"));
                v.SameNum("ac_u32", u.ac, v.Num("ac_u32"));
            }
            v.SameBytes("payload", r.payload, v.Hex("payload"));
        }
    } else if (kind == "nick_page") {
        silkroad::smc::sr_user_data::NickPageResult r;
        const bool ok = silkroad::smc::sr_user_data::ParseNickPage(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.Same("failed", r.failed ? "1" : "0", v.Raw("failed"));
            v.SameNum("error_u8", r.error_code, v.Num("error_u8"));
            v.SameNum("flag_u8", r.flag, v.Num("flag_u8"));
            v.SameNum("shard_u16", r.shard, v.Num("shard_u16"));
            v.SameNum("entries", static_cast<unsigned>(r.entries.size()), v.Dec("entries"));
            for (size_t i = 0; i < r.entries.size() && i < v.Dec("entries"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                v.SameBytes((p + "name").c_str(), Bytes(r.entries[i].name.begin(), r.entries[i].name.end()),
                            v.Hex(p + "name"));
                v.SameBytes((p + "nick").c_str(), Bytes(r.entries[i].nick.begin(), r.entries[i].nick.end()),
                            v.Hex(p + "nick"));
            }
        }
    } else if (kind == "item_page") {
        silkroad::smc::sr_user_data::ItemPageResult r;
        const bool ok = silkroad::smc::sr_user_data::ParseItemPage(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.Same("failed", r.failed ? "1" : "0", v.Raw("failed"));
            v.SameNum("error_u8", r.error_code, v.Num("error_u8"));
            v.SameNum("first_u8", r.first, v.Num("first_u8"));
            v.SameNum("second_u8", r.second, v.Num("second_u8"));
            v.SameNum("records", static_cast<unsigned>(r.records.size()), v.Dec("records"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("records"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                v.SameBytes((p + "raw").c_str(), r.records[i], v.Hex(p + "raw"));
            }
        }
    } else if (kind == "union_page") {
        silkroad::smc::sr_user_data::UnionPageResult r;
        const bool ok = silkroad::smc::sr_user_data::ParseUnionPage(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.Same("failed", r.failed ? "1" : "0", v.Raw("failed"));
            v.SameNum("error_u8", r.error_code, v.Num("error_u8"));
            v.SameNum("flag_u8", r.flag, v.Num("flag_u8"));
            v.Same("has_union", r.has_union ? "1" : "0", v.Raw("has_union"));
            if (r.has_union) {
                v.SameBytes("union_name", Bytes(r.union_name.begin(), r.union_name.end()), v.Hex("union_name"));
                v.SameNum("field_u16", r.field, v.Num("field_u16"));
                v.Same("value", std::to_string(r.value), v.Raw("value"));
                v.SameBytes("introduction", Bytes(r.introduction.begin(), r.introduction.end()), v.Hex("introduction"));
                v.SameNum("introduction_flag_u8", r.introduction_flag, v.Num("introduction_flag_u8"));
                v.SameNum("member_count_u32", r.member_count, v.Num("member_count_u32"));
                v.SameNum("members", static_cast<unsigned>(r.members.size()), v.Dec("members"));
                for (size_t i = 0; i < r.members.size() && i < v.Dec("members"); ++i) {
                    const std::string p = "r" + std::to_string(i) + "_";
                    v.SameBytes((p + "name").c_str(), Bytes(r.members[i].name.begin(), r.members[i].name.end()),
                                v.Hex(p + "name"));
                    v.SameNum((p + "rank_u8").c_str(), r.members[i].rank, v.Num(p + "rank_u8"));
                }
                v.SameNum("records_u32", static_cast<unsigned>(r.records.size()), v.Num("records_u32"));
                for (size_t i = 0; i < r.records.size(); ++i) {
                    const std::string p = "r" + std::to_string(i) + "_value_u32";
                    v.SameNum(p.c_str(), r.records[i], v.Num(p));
                }
                v.SameNum("siege_flags_u8", r.siege_flags, v.Num("siege_flags_u8"));
                v.SameNum("siege_entries_u32", static_cast<unsigned>(r.siege_entries.size()),
                          v.Num("siege_entries_u32"));
                for (size_t i = 0; i < r.siege_entries.size(); ++i) {
                    const std::string p = "e" + std::to_string(i) + "_";
                    v.SameNum((p + "kind_u8").c_str(), r.siege_entries[i].first, v.Num(p + "kind_u8"));
                    v.SameBytes((p + "text").c_str(),
                                Bytes(r.siege_entries[i].second.begin(), r.siege_entries[i].second.end()),
                                v.Hex(p + "text"));
                }
            }
        }
    } else if (kind == "rank_text") {
        v.Same("text", silkroad::smc::sr_user_data::UnionRankName(static_cast<uint8_t>(v.Num("rank_u8"))), v.Raw("text"));
    } else if (kind == "relay_error") {
        silkroad::smc::sr_user_data::RelayError r;
        const bool ok = silkroad::smc::sr_user_data::ParseRelayError(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("body_id_u16", r.body_id, v.Num("body_id_u16"));
            v.SameNum("inner_opcode_u16", r.opcode, v.Num("inner_opcode_u16"));
        }
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "inner_history") value = silkroad::smc::sr_user_data::kInnerHistory;
        else if (name == "inner_detail") value = silkroad::smc::sr_user_data::kInnerDetail;
        else if (name == "inner_nick") value = silkroad::smc::sr_user_data::kInnerNick;
        else if (name == "page_data") value = silkroad::smc::sr_user_data::kOpPageData;
        else if (name == "nick_page") value = silkroad::smc::sr_user_data::kOpNickPage;
        else if (name == "item_page") value = silkroad::smc::sr_user_data::kOpItemPage;
        else if (name == "union_page") value = silkroad::smc::sr_user_data::kOpUnionPage;
        else if (name == "relay_error") value = silkroad::smc::sr_user_data::kOpRelayError;
        else if (name == "max_name_bytes") value = static_cast<unsigned>(silkroad::smc::sr_user_data::kMaxNameBytes);
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

// SR_UserEdit parts: comma separated b:HH, t:TEXT and n:W:HEX, '-' for none. The text form is the
// same as a plain text field (repeat:<char>:<count>); a number is the value in HEX, most
// significant digit first, which the builder writes little-endian.
std::vector<std::string> SplitCommas(const std::string &v) {
    std::vector<std::string> items;
    if (v == "-" || v.empty()) return items;
    size_t start = 0;
    for (;;) {
        const size_t comma = v.find(',', start);
        if (comma == std::string::npos) {
            items.push_back(v.substr(start));
            return items;
        }
        items.push_back(v.substr(start, comma - start));
        start = comma + 1;
    }
}

std::string PartText(const std::string &v) {
    if (v == "-") return std::string();
    if (v.compare(0, 7, "repeat:") == 0 && v.size() >= 10 && v[8] == ':') {
        return std::string(static_cast<size_t>(std::strtoul(v.c_str() + 9, nullptr, 10)), v[7]);
    }
    return v;
}

std::vector<silkroad::smc::sr_user_edit::Part> PartsOf(const View &v, const std::string &key) {
    typedef silkroad::smc::sr_user_edit::Part Part;
    std::vector<Part> parts;
    const std::vector<std::string> items = SplitCommas(v.Raw(key));
    for (size_t i = 0; i < items.size(); ++i) {
        const std::string &item = items[i];
        if (item.compare(0, 2, "b:") == 0) {
            parts.push_back(silkroad::smc::sr_user_edit::BytePart(
                static_cast<uint8_t>(std::strtoul(item.c_str() + 2, nullptr, 16))));
        } else if (item.compare(0, 2, "t:") == 0) {
            parts.push_back(silkroad::smc::sr_user_edit::TextPart(PartText(item.substr(2))));
        } else if (item.compare(0, 2, "n:") == 0) {
            const size_t colon = item.find(':', 2);
            if (colon == std::string::npos) {
                Fail(v.Where(), "part '" + item + "' has no value");
                return parts;
            }
            const uint8_t width = static_cast<uint8_t>(std::strtoul(item.substr(2, colon - 2).c_str(), nullptr, 10));
            const uint64_t number = std::strtoull(item.substr(colon + 1).c_str(), nullptr, 16);
            parts.push_back(silkroad::smc::sr_user_edit::NumberPart(width, number));
        } else {
            Fail(v.Where(), "unknown part '" + item + "'");
            return parts;
        }
    }
    return parts;
}

void SrUserEditCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "request") {
        const std::string m = v.Raw("message");
        if (m == "edit") {
            const uint16_t inner = v.Has("inner_opcode_u16")
                                       ? static_cast<uint16_t>(v.Num("inner_opcode_u16"))
                                       : silkroad::smc::sr_user_edit::kInnerEdit;
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildEdit(inner, PartsOf(v, "parts")));
        } else if (m == "account_lookup") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildAccountLookup(v.Str("text")));
        } else if (m == "char_lookup") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildCharLookup(
                              static_cast<uint8_t>(v.Num("sel1_u8")), static_cast<uint8_t>(v.Num("sel2_u8")),
                              v.Str("char_name")));
        } else if (m == "char_delete") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildCharDelete(
                              static_cast<uint8_t>(v.Num("sel1_u8")), static_cast<uint8_t>(v.Num("sel2_u8")),
                              v.Str("char_name")));
        } else if (m == "char_stat_edit") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildCharStatEdit(
                              v.Str("name"), static_cast<uint8_t>(v.Num("byte_a_u8")),
                              static_cast<uint8_t>(v.Num("byte_b_u8")), static_cast<uint16_t>(v.Num("word_a_u16")),
                              static_cast<uint16_t>(v.Num("word_b_u16")), static_cast<uint16_t>(v.Num("word_c_u16")),
                              v.Num("dword_u32"), std::strtoull(v.Raw("qword_a_u64").c_str(), nullptr, 16),
                              std::strtoull(v.Raw("qword_b_u64").c_str(), nullptr, 16)));
        } else if (m == "char_edit") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildCharEdit(
                              static_cast<uint8_t>(v.Num("sel1_u8")), static_cast<uint8_t>(v.Num("sel2_u8")),
                              v.Str("name"), PartsOf(v, "tail")));
        } else if (m == "record_edit") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildRecordEdit(
                              v.Str("text"), static_cast<uint16_t>(v.Num("f0_u16")), v.Num("f1_u32"), v.Num("f2_u32"),
                              v.Num("f3_u32"), static_cast<uint16_t>(v.Num("f4_u16"))));
        } else if (m == "item_search") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildItemSearch(static_cast<uint8_t>(v.Num("page_u8")),
                                                                       v.Str("owner_name")));
        } else if (m == "item_search_serial") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildItemSearchBySerial(
                              static_cast<uint8_t>(v.Num("page_u8")), std::strtoull(v.Raw("serial_u64").c_str(), nullptr, 16)));
        } else if (m == "item_delete") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildItemDelete(
                              static_cast<uint8_t>(v.Num("sel1_u8")), static_cast<uint8_t>(v.Num("sel2_u8")),
                              static_cast<uint8_t>(v.Num("sel3_u8")), v.Str("owner"), PartsOf(v, "tail")));
        } else if (m == "add_item") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildAddItem(
                              static_cast<uint8_t>(v.Num("sel1_u8")), static_cast<uint8_t>(v.Num("sel2_u8")),
                              static_cast<uint8_t>(v.Num("sel3_u8")), v.Str("owner"), PartsOf(v, "tail")));
        } else if (m == "rename") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildRenameChar(
                              static_cast<uint8_t>(v.Num("sel1_u8")), static_cast<uint8_t>(v.Num("sel2_u8")),
                              PartsOf(v, "before"), v.Str("new_name")));
        } else if (m == "guild") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildGuildLookup(
                              static_cast<uint8_t>(v.Num("sel1_u8")), static_cast<uint8_t>(v.Num("sel2_u8")),
                              v.Str("guild_name")));
        } else if (m == "account_characters") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildAccountCharacters(v.Num("jid_u32")));
        } else if (m == "guild_data") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildGuildData(
                              static_cast<silkroad::smc::sr_user_edit::GuildKey>(v.Num("key_u8")), v.Str("name")));
        } else if (m == "member_nick") {
            const std::vector<std::string> raw = SplitCommas(v.Raw("nicks"));
            std::vector<std::string> nicks;
            for (size_t i = 0; i < raw.size(); ++i) nicks.push_back(PartText(raw[i]));
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildMemberNick(
                              static_cast<uint8_t>(v.Num("sel1_u8")), static_cast<uint8_t>(v.Num("sel2_u8")), nicks));
        } else if (m == "numeric") {
            CheckBuilt(v, silkroad::smc::sr_user_edit::BuildNumericEdit(
                              v.Str("text1"), v.Str("text2"), static_cast<uint8_t>(v.Num("flag_u8")), v.Num("value_a_u32"),
                              v.Num("value_b_u32"), v.Num("value_c_u32")));
        } else {
            Fail(v.Where(), "unknown message '" + m + "'");
        }
    } else if (kind == "edit_result") {
        silkroad::smc::sr_user_edit::EditResult r;
        const bool ok = silkroad::smc::sr_user_edit::ParseEditResult(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameBytes("body_hex", r.body, v.Hex("body_hex"));
            v.Same("failed", r.failed ? "1" : "0", v.Raw("failed"));
            if (r.failed) {
                v.SameNum("error_code_u8", r.error_code, v.Num("error_code_u8"));
            } else {
                v.SameNum("mode_u8", r.mode, v.Num("mode_u8"));
                v.SameNum("page_u8", r.page, v.Num("page_u8"));
                v.SameBytes("payload_hex", r.payload, v.Hex("payload_hex"));
            }
        }
    } else if (kind == "account_result") {
        silkroad::smc::sr_user_edit::AccountResult r;
        const bool ok = silkroad::smc::sr_user_edit::ParseAccountResult(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameBytes("body_hex", r.body, v.Hex("body_hex"));
            v.Same("failed", r.failed ? "1" : "0", v.Raw("failed"));
            if (r.failed) v.SameNum("error_code_u8", r.error_code, v.Num("error_code_u8"));
            else v.SameNum("jid_u32", r.jid, v.Num("jid_u32"));
        }
    } else if (kind == "relay_error") {
        silkroad::smc::sr_user_edit::RelayError r;
        const bool ok = silkroad::smc::sr_user_edit::ParseRelayError(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("body_id_u16", r.body_id, v.Num("body_id_u16"));
            v.SameNum("inner_opcode_u16", r.opcode, v.Num("inner_opcode_u16"));
        }
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "inner_edit") value = silkroad::smc::sr_user_edit::kInnerEdit;
        else if (name == "account_lookup") value = silkroad::smc::sr_user_edit::kOpAccountLookup;
        else if (name == "edit_result") value = silkroad::smc::sr_user_edit::kOpEditResult;
        else if (name == "account_result") value = silkroad::smc::sr_user_edit::kOpAccountResult;
        else if (name == "relay_error") value = silkroad::smc::sr_user_edit::kOpRelayError;
        else if (name == "max_char_name_bytes") value = static_cast<unsigned>(silkroad::smc::sr_user_edit::kMaxCharNameBytes);
        else if (name == "max_user_name_bytes") value = static_cast<unsigned>(silkroad::smc::sr_user_edit::kMaxUserNameBytes);
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

// SR_Statistics: the report key request (0x4005), the 0x8005 answer with its fixed-size records, the
// 0xB203 relay failure and the per-kind record sizes.
void SrStatisticsCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "query") {
        silkroad::smc::sr_statistics::StatisticsQuery q;
        q.kind = static_cast<uint8_t>(v.Num("kind_u8"));
        if (v.Has("distribution_u8")) q.distribution = static_cast<uint8_t>(v.Num("distribution_u8"));
        if (v.Has("resolution_u8")) q.resolution = static_cast<uint8_t>(v.Num("resolution_u8"));
        if (v.Has("date1")) q.date1 = v.Str("date1");
        if (v.Has("date2")) q.date2 = v.Str("date2");
        CheckBuilt(v, silkroad::smc::sr_statistics::BuildStatisticsQuery(q));
    } else if (kind == "report") {
        silkroad::smc::sr_statistics::ReportResult r;
        const bool ok = silkroad::smc::sr_statistics::ParseReport(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("error_code_u8", r.error_code, v.Num("error_code_u8"));
            v.Same("has_kind", r.has_kind ? "1" : "0", v.Raw("has_kind"));
            v.SameNum("report_kind_u8", r.kind, v.Num("report_kind_u8"));
            v.SameNum("rows", static_cast<unsigned>(r.rows.size()), v.Dec("rows"));
            for (size_t i = 0; i < r.rows.size() && i < v.Dec("rows"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                v.SameBytes((p + "name").c_str(), Bytes(r.rows[i].name.begin(), r.rows[i].name.end()), v.Hex(p + "name"));
                v.SameBytes((p + "detail").c_str(), Bytes(r.rows[i].detail.begin(), r.rows[i].detail.end()),
                            v.Hex(p + "detail"));
                v.SameBytes((p + "raw").c_str(), r.rows[i].bytes, v.Hex(p + "raw"));
            }
        }
    } else if (kind == "last_logout_row") {
        silkroad::smc::sr_statistics::ReportRow row;
        row.bytes = v.Hex("raw");
        silkroad::smc::sr_statistics::LastLogoutRecord ll;
        const bool ok = silkroad::smc::sr_statistics::DecodeLastLogout(row, ll);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.Same("begin_time", ll.begin_time, v.Str("begin_time"));
            v.Same("end_time", ll.end_time, v.Str("end_time"));
            v.SameNum("begin_level_u8", ll.begin_level, v.Num("begin_level_u8"));
            v.SameNum("end_level_u8", ll.end_level, v.Num("end_level_u8"));
            v.SameNum("logout_count_u32", ll.logout_count, v.Num("logout_count_u32"));
            v.SameNum("total_count_u32", ll.total_count, v.Num("total_count_u32"));
        }
    } else if (kind == "error_text") {
        v.Same("text", silkroad::smc::sr_statistics::ReportErrorText(static_cast<uint8_t>(v.Num("code_u8"))),
               v.Str("text"));
    } else if (kind == "record_size") {
        v.SameNum("size_u32", static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(
                                      static_cast<uint8_t>(v.Num("record_kind_u8")))),
                  v.Num("size_u32"));
    } else if (kind == "relay_error") {
        silkroad::smc::sr_statistics::RelayError r;
        const bool ok = silkroad::smc::sr_statistics::ParseRelayError(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("body_id_u16", r.body_id, v.Num("body_id_u16"));
            v.SameNum("inner_opcode_u16", r.opcode, v.Num("inner_opcode_u16"));
        }
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "op_report") value = silkroad::smc::sr_statistics::kOpReport;
        else if (name == "op_report_result") value = silkroad::smc::sr_statistics::kOpReportResult;
        else if (name == "op_relay_error") value = silkroad::smc::sr_statistics::kOpRelayError;
        else if (name == "report_failure") value = 2u;
        else if (name == "kind_gold_amount") value = silkroad::smc::sr_statistics::kKindGoldAmount;
        else if (name == "kind_level_distribution") value = silkroad::smc::sr_statistics::kKindLevelDistribution;
        else if (name == "kind_char_last_logout") value = silkroad::smc::sr_statistics::kKindCharLastLogout;
        else if (name == "kind_level_ranking") value = silkroad::smc::sr_statistics::kKindLevelRanking;
        else if (name == "kind_gold_by_level_bound") value = silkroad::smc::sr_statistics::kKindGoldByLevelBound;
        else if (name == "kind_guild") value = silkroad::smc::sr_statistics::kKindGuild;
        else if (name == "kind_char_gold_ranking") value = silkroad::smc::sr_statistics::kKindCharGoldRanking;
        else if (name == "kind_cash_item_ranking") value = silkroad::smc::sr_statistics::kKindCashItemRanking;
        else if (name == "kind_char_type_distribution") value = silkroad::smc::sr_statistics::kKindCharTypeDistribution;
        else if (name == "kind_user_gold_ranking") value = silkroad::smc::sr_statistics::kKindUserGoldRanking;
        else if (name == "kind_current_trijob_rewards") value = silkroad::smc::sr_statistics::kKindCurrentTrijobRewards;
        else if (name == "kind_gold_increment_by_trade") value = silkroad::smc::sr_statistics::kKindGoldIncrementByTrade;
        else if (name == "kind_training_camp_ranking") value = silkroad::smc::sr_statistics::kKindTrainingCampRanking;
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

// "Y-M-D h:m:s" (no zero padding) of a vector field -> a ScheduleTime with zero reserved bytes.
silkroad::smc::sr_scheduler::ScheduleTime SchedTime(const View &v, const std::string &key) {
    silkroad::smc::sr_scheduler::ScheduleTime t;
    unsigned y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
    if (std::sscanf(v.Raw(key).c_str(), "%u-%u-%u %u:%u:%u", &y, &mo, &d, &h, &mi, &se) != 6) {
        Fail(v.Where(), "'" + key + "' is not Y-M-D h:m:s");
        return t;
    }
    t.year = static_cast<uint16_t>(y);
    t.month = static_cast<uint16_t>(mo);
    t.day = static_cast<uint16_t>(d);
    t.hour = static_cast<uint16_t>(h);
    t.minute = static_cast<uint16_t>(mi);
    t.second = static_cast<uint16_t>(se);
    return t;
}

// The record described by the fields with the given prefix (see the header of sr_scheduler.txt).
silkroad::smc::sr_scheduler::ScheduleRecord SchedRecord(const View &v, const std::string &p) {
    namespace ss = silkroad::smc::sr_scheduler;
    ss::ScheduleRecord r;
    r.schedule_index = v.Num(p + "schedule_index_u32");
    r.define_index = v.Num(p + "define_index_u32");
    r.start = SchedTime(v, p + "start");
    r.end = SchedTime(v, p + "end");
    r.type = v.Num(p + "type_u32");
    r.type_data = v.Num(p + "type_data_u32");
    r.day_of_week = static_cast<uint8_t>(v.Num(p + "day_of_week_u8"));
    r.day = static_cast<uint8_t>(v.Num(p + "day_u8"));
    r.week = static_cast<uint8_t>(v.Num(p + "week_u8"));
    r.month = static_cast<uint8_t>(v.Num(p + "month_u8"));
    r.start_hour = static_cast<uint8_t>(v.Num(p + "start_hour_u8"));
    r.start_minute = static_cast<uint8_t>(v.Num(p + "start_minute_u8"));
    r.start_second = static_cast<uint8_t>(v.Num(p + "start_second_u8"));
    r.duration_seconds = v.Num(p + "duration_u32");
    r.repeat_minutes = v.Num(p + "repeat_u32");
    r.active_minutes = v.Num(p + "active_u32");
    ss::SetParamText(r, v.Str(p + "param"));
    ss::SetDescriptionText(r, v.Str(p + "description"));
    return r;
}

// Compares a decoded record with the fields of the case, field by field.
void SameSchedRecord(const View &v, const std::string &p, const silkroad::smc::sr_scheduler::ScheduleRecord &got) {
    namespace ss = silkroad::smc::sr_scheduler;
    const ss::ScheduleRecord want = SchedRecord(v, p);
    const auto t = [&](const char *what, const ss::ScheduleTime &g, const ss::ScheduleTime &w) {
        v.Same((p + what).c_str(), ss::FormatScheduleTime(g), ss::FormatScheduleTime(w));
        v.SameNum((p + what + std::string("_reserved")).c_str(), g.reserved, 0);
    };
    v.SameNum((p + "schedule_index").c_str(), got.schedule_index, want.schedule_index);
    v.SameNum((p + "define_index").c_str(), got.define_index, want.define_index);
    t("start", got.start, want.start);
    t("end", got.end, want.end);
    v.SameNum((p + "type").c_str(), got.type, want.type);
    v.SameNum((p + "type_data").c_str(), got.type_data, want.type_data);
    v.SameNum((p + "day_of_week").c_str(), got.day_of_week, want.day_of_week);
    v.SameNum((p + "day").c_str(), got.day, want.day);
    v.SameNum((p + "week").c_str(), got.week, want.week);
    v.SameNum((p + "month").c_str(), got.month, want.month);
    v.SameNum((p + "start_hour").c_str(), got.start_hour, want.start_hour);
    v.SameNum((p + "start_minute").c_str(), got.start_minute, want.start_minute);
    v.SameNum((p + "start_second").c_str(), got.start_second, want.start_second);
    v.SameNum((p + "duration").c_str(), got.duration_seconds, want.duration_seconds);
    v.SameNum((p + "repeat").c_str(), got.repeat_minutes, want.repeat_minutes);
    v.SameNum((p + "active").c_str(), got.active_minutes, want.active_minutes);
    v.Same((p + "param").c_str(), ss::ParamText(got), ss::ParamText(want));
    v.Same((p + "description").c_str(), ss::DescriptionText(got), ss::DescriptionText(want));
}

// SR_Scheduler: the four inner requests, the four answers, the per-kind record layouts and the relay failure.
void SrSchedulerCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "define_list_request") {
        CheckBuilt(v, silkroad::smc::sr_scheduler::BuildScheduleDefineList());
    } else if (kind == "create") {
        CheckBuilt(v, silkroad::smc::sr_scheduler::BuildScheduleCreate(v.Num("argument_define_index_u32"), SchedRecord(v, "")));
    } else if (kind == "delete") {
        CheckBuilt(v, silkroad::smc::sr_scheduler::BuildScheduleDelete(v.Num("define_index_u32"), v.Num("schedule_index_u32")));
    } else if (kind == "list") {
        CheckBuilt(v, silkroad::smc::sr_scheduler::BuildScheduleList(v.Num("define_index_u32")));
    } else if (kind == "log_request") {
        CheckBuilt(v, silkroad::smc::sr_scheduler::BuildScheduleLog(v.Str("begin"), v.Str("end")));
    } else if (kind == "define_list") {
        silkroad::smc::sr_scheduler::DefineListResult r;
        const bool ok = silkroad::smc::sr_scheduler::ParseDefineList(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("server_time_u32", r.server_time, v.Num("server_time_u32"));
            v.SameNum("rows", static_cast<unsigned>(r.rows.size()), v.Dec("rows"));
            for (size_t i = 0; i < r.rows.size() && i < v.Dec("rows"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                v.SameNum((p + "index_u32").c_str(), r.rows[i].index, v.Num(p + "index_u32"));
                v.SameBytes((p + "name").c_str(), Bytes(r.rows[i].name.begin(), r.rows[i].name.end()), v.Hex(p + "name"));
                v.SameBytes((p + "description").c_str(), Bytes(r.rows[i].description.begin(), r.rows[i].description.end()),
                            v.Hex(p + "description"));
            }
        }
    } else if (kind == "schedule_list") {
        silkroad::smc::sr_scheduler::ScheduleListResult r;
        const bool ok = silkroad::smc::sr_scheduler::ParseScheduleList(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("rows", static_cast<unsigned>(r.rows.size()), v.Dec("rows"));
            for (size_t i = 0; i < r.rows.size() && i < v.Dec("rows"); ++i) {
                SameSchedRecord(v, "r" + std::to_string(i) + "_", r.rows[i]);
            }
        }
    } else if (kind == "action_answer") {
        silkroad::smc::sr_scheduler::ActionAnswer r;
        const bool ok = silkroad::smc::sr_scheduler::ParseActionAnswer(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("action_u8", r.action, v.Num("action_u8"));
            v.SameNum("define_index_u32", r.define_index, v.Num("define_index_u32"));
            v.SameNum("schedule_index_u32", r.schedule_index, v.Num("schedule_index_u32"));
            SameSchedRecord(v, "rec_", r.record);
        }
    } else if (kind == "action_result") {
        silkroad::smc::sr_scheduler::RawResult r;
        const bool ok = silkroad::smc::sr_scheduler::ParseActionResult(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") v.SameBytes("body_hex", r.body, v.Hex("body_hex"));
    } else if (kind == "log_list") {
        silkroad::smc::sr_scheduler::LogResult r;
        const bool ok = silkroad::smc::sr_scheduler::ParseLogList(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("rows", static_cast<unsigned>(r.rows.size()), v.Dec("rows"));
            for (size_t i = 0; i < r.rows.size() && i < v.Dec("rows"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::sr_scheduler::LogRow &row = r.rows[i];
                v.SameNum((p + "log_index_u32").c_str(), row.log_index, v.Num(p + "log_index_u32"));
                v.SameBytes((p + "server_type").c_str(), Bytes(row.server_type.begin(), row.server_type.end()),
                            v.Hex(p + "server_type"));
                v.SameNum((p + "server_body_u32").c_str(), row.server_body_id, v.Num(p + "server_body_u32"));
                v.SameBytes((p + "define_name").c_str(), Bytes(row.define_name.begin(), row.define_name.end()),
                            v.Hex(p + "define_name"));
                v.SameNum((p + "schedule_index_u32").c_str(), row.schedule_index, v.Num(p + "schedule_index_u32"));
                v.SameBytes((p + "occurrence_type").c_str(), Bytes(row.occurrence_type.begin(), row.occurrence_type.end()),
                            v.Hex(p + "occurrence_type"));
                v.SameBytes((p + "occurrence_time").c_str(), Bytes(row.occurrence_time.begin(), row.occurrence_time.end()),
                            v.Hex(p + "occurrence_time"));
                if (v.Has(p + "occurrence_text")) {
                    v.Same((p + "occurrence_text").c_str(),
                           silkroad::smc::sr_scheduler::FormatScheduleTime(
                               silkroad::smc::sr_scheduler::ScheduleTimeFromBytes(row.occurrence_time)),
                           v.Raw(p + "occurrence_text"));
                }
            }
        }
    } else if (kind == "relay_error") {
        silkroad::smc::sr_scheduler::RelayError r;
        const bool ok = silkroad::smc::sr_scheduler::ParseRelayError(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("body_id_u16", r.body_id, v.Num("body_id_u16"));
            v.SameNum("inner_opcode_u16", r.opcode, v.Num("inner_opcode_u16"));
        }
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "op_define_list") value = silkroad::smc::sr_scheduler::kOpDefineList;
        else if (name == "op_schedule_list") value = silkroad::smc::sr_scheduler::kOpScheduleList;
        else if (name == "op_schedule_action") value = silkroad::smc::sr_scheduler::kOpScheduleAction;
        else if (name == "schedule_record_bytes") value = static_cast<unsigned>(silkroad::smc::sr_scheduler::kScheduleRecordBytes);
        else if (name == "action_create") value = silkroad::smc::sr_scheduler::kActionCreate;
        else if (name == "action_delete") value = silkroad::smc::sr_scheduler::kActionDelete;
        else if (name == "op_schedule_log") value = silkroad::smc::sr_scheduler::kOpScheduleLog;
        else if (name == "op_define_list_result") value = silkroad::smc::sr_scheduler::kOpDefineListResult;
        else if (name == "op_schedule_list_result") value = silkroad::smc::sr_scheduler::kOpScheduleListResult;
        else if (name == "op_action_result") value = silkroad::smc::sr_scheduler::kOpActionResult;
        else if (name == "op_log_result") value = silkroad::smc::sr_scheduler::kOpLogResult;
        else if (name == "op_relay_error") value = silkroad::smc::sr_scheduler::kOpRelayError;
        else if (name == "define_name_bytes") value = static_cast<unsigned>(silkroad::smc::sr_scheduler::kDefineNameBytes);
        else if (name == "define_desc_bytes") value = static_cast<unsigned>(silkroad::smc::sr_scheduler::kDefineDescBytes);
        else if (name == "occurrence_time_bytes")
            value = static_cast<unsigned>(silkroad::smc::sr_scheduler::kOccurrenceTimeBytes);
        else if (name == "log_rows_follow") value = 1u;
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

// Security: the description and user requests, the opaque 0xB30x answers, the 0xB400 page with its 518-byte
// records, the account answers and the 0x3306 refresh push.
void SecurityCase(const Case &c) {
    const View v(c);
    const std::string kind = v.Raw("kind");
    std::string why;
    if (kind == "add_description") {
        CheckBuilt(v, silkroad::smc::security::BuildAddDescription(v.Str("name"), v.Str("description")));
    } else if (kind == "delete_description") {
        CheckBuilt(v, silkroad::smc::security::BuildDeleteDescription(v.Num("description_id_u32")));
    } else if (kind == "assign_description") {
        CheckBuilt(v, silkroad::smc::security::BuildAssignDescription(static_cast<uint8_t>(v.Num("group_u8")),
                                                             v.Num("description_id_u32")));
    } else if (kind == "unassign_description") {
        CheckBuilt(v, silkroad::smc::security::BuildUnassignDescription(static_cast<uint8_t>(v.Num("group_u8")),
                                                               v.Num("description_id_u32")));
    } else if (kind == "edit_description") {
        CheckBuilt(v, silkroad::smc::security::BuildEditDescription(v.Num("description_id_u32"), v.Str("description")));
    } else if (kind == "query_users") {
        CheckBuilt(v, silkroad::smc::security::BuildQueryUsers(v.Str("query")));
    } else if (kind == "add_user") {
        CheckBuilt(v, silkroad::smc::security::BuildAddUser(v.Hex("record")));
    } else if (kind == "delete_user") {
        CheckBuilt(v, silkroad::smc::security::BuildDeleteUser(v.Num("user_id_u32")));
    } else if (kind == "change_user") {
        CheckBuilt(v, silkroad::smc::security::BuildChangeUser(v.Hex("record")));
    } else if (kind == "raw_result") {
        silkroad::smc::security::RawResult r;
        const std::string message = v.Raw("message");
        bool ok = false;
        if (message == "add_description") ok = silkroad::smc::security::ParseAddDescriptionResult(Pkt(v), r, why);
        else if (message == "delete_description") ok = silkroad::smc::security::ParseDeleteDescriptionResult(Pkt(v), r, why);
        else if (message == "assign_description") ok = silkroad::smc::security::ParseAssignDescriptionResult(Pkt(v), r, why);
        else if (message == "unassign_description") ok = silkroad::smc::security::ParseUnassignDescriptionResult(Pkt(v), r, why);
        else if (message == "edit_description") ok = silkroad::smc::security::ParseEditDescriptionResult(Pkt(v), r, why);
        else {
            Fail(v.Where(), "unknown message '" + message + "'");
            return;
        }
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") v.SameBytes("body_hex", r.body, v.Hex("body_hex"));
    } else if (kind == "description_refreshed") {
        silkroad::smc::security::DescriptionRefreshed r;
        const bool ok = silkroad::smc::security::ParseDescriptionRefreshed(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") v.SameNum("body_size", static_cast<unsigned>(r.body_size), v.Dec("body_size"));
    } else if (kind == "user_list") {
        silkroad::smc::security::UserListResult r;
        const bool ok = silkroad::smc::security::ParseUserList(Pkt(v), r, why);
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("error_code_u8", r.error_code, v.Num("error_code_u8"));
            v.SameNum("rows", static_cast<unsigned>(r.records.size()), v.Dec("rows"));
            for (size_t i = 0; i < r.records.size() && i < v.Dec("rows"); ++i) {
                const std::string p = "r" + std::to_string(i) + "_";
                const silkroad::smc::security::UserRecord &rec = r.records[i];
                v.SameNum((p + "jid_u32").c_str(), silkroad::smc::security::UserRecordId(rec), v.Num(p + "jid_u32"));
                const std::string userId =
                    silkroad::smc::security::UserRecordText(rec, silkroad::smc::security::kRecordUserId, 128);
                v.SameBytes((p + "user_id").c_str(), Bytes(userId.begin(), userId.end()), v.Hex(p + "user_id"));
                const std::string password =
                    silkroad::smc::security::UserRecordText(rec, silkroad::smc::security::kRecordPassword, 32);
                v.SameBytes((p + "password").c_str(), Bytes(password.begin(), password.end()), v.Hex(p + "password"));
                const std::string name =
                    silkroad::smc::security::UserRecordText(rec, silkroad::smc::security::kRecordName, 16);
                v.SameBytes((p + "name").c_str(), Bytes(name.begin(), name.end()), v.Hex(p + "name"));
                const std::string org =
                    silkroad::smc::security::UserRecordText(rec, silkroad::smc::security::kRecordOrg, 128);
                v.SameBytes((p + "org").c_str(), Bytes(org.begin(), org.end()), v.Hex(p + "org"));
                const std::string role =
                    silkroad::smc::security::UserRecordText(rec, silkroad::smc::security::kRecordRole, 128);
                v.SameBytes((p + "role").c_str(), Bytes(role.begin(), role.end()), v.Hex(p + "role"));
                const std::string ip = silkroad::smc::security::UserRecordText(rec, silkroad::smc::security::kRecordIp, 16);
                v.SameBytes((p + "ip").c_str(), Bytes(ip.begin(), ip.end()), v.Hex(p + "ip"));
                v.SameNum((p + "primary_u8").c_str(), rec.raw[silkroad::smc::security::kRecordSecPrimary],
                          v.Num(p + "primary_u8"));
                v.SameNum((p + "content_u8").c_str(), rec.raw[silkroad::smc::security::kRecordSecContent],
                          v.Num(p + "content_u8"));
            }
        }
    } else if (kind == "record_text") {
        const Bytes raw = v.Hex("record");
        if (raw.size() != silkroad::smc::security::kUserRecordSize) {
            Fail(v.Where(), "record is not 0x206 bytes");
            return;
        }
        silkroad::smc::security::UserRecord rec;
        std::copy(raw.begin(), raw.end(), rec.raw.begin());
        const std::string text =
            silkroad::smc::security::UserRecordText(rec, v.Num("offset_u32"), v.Num("width_u32"));
        v.SameBytes("text", Bytes(text.begin(), text.end()), v.Hex("text"));
    } else if (kind == "account_result") {
        silkroad::smc::security::AccountResult r;
        const std::string message = v.Raw("message");
        bool ok = false;
        if (message == "add_user") ok = silkroad::smc::security::ParseAddUserResult(Pkt(v), r, why);
        else if (message == "delete_user") ok = silkroad::smc::security::ParseDeleteUserResult(Pkt(v), r, why);
        else if (message == "change_user") ok = silkroad::smc::security::ParseChangeUserResult(Pkt(v), r, why);
        else {
            Fail(v.Where(), "unknown message '" + message + "'");
            return;
        }
        v.Same("result", ok ? "ok" : "refused", v.Raw("result"));
        if (ok && v.Raw("result") == "ok") {
            v.SameNum("result_u8", r.result, v.Num("result_u8"));
            v.SameNum("error_code_u8", r.error_code, v.Num("error_code_u8"));
            v.Same("failed", r.failed() ? "1" : "0", v.Raw("failed"));
        }
    } else if (kind == "constant") {
        const std::string name = v.Raw("name");
        unsigned value = 0;
        if (name == "op_add_description") value = silkroad::smc::security::kOpAddDescription;
        else if (name == "op_delete_description") value = silkroad::smc::security::kOpDeleteDescription;
        else if (name == "op_assign_description") value = silkroad::smc::security::kOpAssignDescription;
        else if (name == "op_unassign_description") value = silkroad::smc::security::kOpUnassignDescription;
        else if (name == "op_edit_description") value = silkroad::smc::security::kOpEditDescription;
        else if (name == "op_query_users") value = silkroad::smc::security::kOpQueryUsers;
        else if (name == "op_add_user") value = silkroad::smc::security::kOpAddUser;
        else if (name == "op_delete_user") value = silkroad::smc::security::kOpDeleteUser;
        else if (name == "op_change_user") value = silkroad::smc::security::kOpChangeUser;
        else if (name == "op_add_description_result") value = silkroad::smc::security::kOpAddDescriptionResult;
        else if (name == "op_delete_description_result") value = silkroad::smc::security::kOpDeleteDescriptionResult;
        else if (name == "op_assign_description_result") value = silkroad::smc::security::kOpAssignDescriptionResult;
        else if (name == "op_unassign_description_result") value = silkroad::smc::security::kOpUnassignDescriptionResult;
        else if (name == "op_edit_description_result") value = silkroad::smc::security::kOpEditDescriptionResult;
        else if (name == "op_description_refreshed") value = silkroad::smc::security::kOpDescriptionRefreshed;
        else if (name == "op_user_list") value = silkroad::smc::security::kOpUserList;
        else if (name == "op_add_user_result") value = silkroad::smc::security::kOpAddUserResult;
        else if (name == "op_delete_user_result") value = silkroad::smc::security::kOpDeleteUserResult;
        else if (name == "op_change_user_result") value = silkroad::smc::security::kOpChangeUserResult;
        else if (name == "result_failure") value = silkroad::smc::security::kResultFailure;
        else if (name == "user_record_size") value = static_cast<unsigned>(silkroad::smc::security::kUserRecordSize);
        else if (name == "record_jid") value = static_cast<unsigned>(silkroad::smc::security::kRecordJid);
        else if (name == "record_user_id") value = static_cast<unsigned>(silkroad::smc::security::kRecordUserId);
        else if (name == "record_password") value = static_cast<unsigned>(silkroad::smc::security::kRecordPassword);
        else if (name == "record_name") value = static_cast<unsigned>(silkroad::smc::security::kRecordName);
        else if (name == "record_security_string1") value = static_cast<unsigned>(silkroad::smc::security::kRecordSs1);
        else if (name == "record_security_string2") value = static_cast<unsigned>(silkroad::smc::security::kRecordSs2);
        else if (name == "record_organization") value = static_cast<unsigned>(silkroad::smc::security::kRecordOrg);
        else if (name == "record_role") value = static_cast<unsigned>(silkroad::smc::security::kRecordRole);
        else if (name == "record_primary_security") value = static_cast<unsigned>(silkroad::smc::security::kRecordSecPrimary);
        else if (name == "record_content_security") value = static_cast<unsigned>(silkroad::smc::security::kRecordSecContent);
        else if (name == "record_ip") value = static_cast<unsigned>(silkroad::smc::security::kRecordIp);
        else if (name == "max_description_name") value = static_cast<unsigned>(silkroad::smc::security::kMaxDescriptionName);
        else if (name == "max_description_text") value = static_cast<unsigned>(silkroad::smc::security::kMaxDescriptionText);
        else if (name == "max_query_text") value = static_cast<unsigned>(silkroad::smc::security::kMaxQueryText);
        else {
            Fail(v.Where(), "unknown constant '" + name + "'");
            return;
        }
        v.SameNum("value_u32", value, v.Num("value_u32"));
    } else {
        Fail(v.Where(), "unknown kind '" + kind + "'");
    }
}

// A file that holds fewer cases than expected is a failure: a parse that finds nothing must not pass.
void RunFile(const char *file, size_t min_cases, void (*run)(const Case &)) {
    const std::vector<Case> cases = Load(file);
    if (cases.size() < min_cases) {
        Fail(file, std::to_string(cases.size()) + " cases, expected at least " + std::to_string(min_cases));
    }
    for (size_t i = 0; i < cases.size(); ++i) {
        for (size_t j = 0; j < i; ++j) {
            if (cases[j].name == cases[i].name) Fail(file, "duplicate case name '" + cases[i].name + "'");
        }
        run(cases[i]);
    }
    std::printf("vectors %s/%s: %u cases\n", kBuild, file, static_cast<unsigned>(cases.size()));
}

}  // namespace

int run_smc_vectors_tests() {
    const int before = check::g_failures;
    RunFile("session.txt", 54, SessionCase);
    RunFile("usercontrol.txt", 44, UserControlCase);
    RunFile("cas.txt", 80, CasCase);
    RunFile("module_patch.txt", 79, ModulePatchCase);
    RunFile("server_control.txt", 111, ServerControlCase);
    RunFile("sr_notice.txt", 21, SrNoticeCase);
    RunFile("notice.txt", 49, NoticeCase);
    RunFile("concurrent_user_log.txt", 16, ConcurrentUserLogCase);
    RunFile("sr_user_punishment.txt", 84, SrUserPunishmentCase);
    RunFile("sr_user_edit.txt", 48, SrUserEditCase);
    RunFile("sr_statistics.txt", 111, SrStatisticsCase);
    RunFile("sr_scheduler.txt", 67, SrSchedulerCase);
    RunFile("security.txt", 116, SecurityCase);
    RunFile("sr_user_log.txt", 241, SrUserLogCase);
    RunFile("sr_user_data.txt", 476, SrUserDataCase);
    if (check::g_failures == before) std::printf("PASS test_smc_vectors\n");
    return 0;
}
