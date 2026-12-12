// server_control: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in server_control.cpp.

#include "silkroad/smc/plugins/server_control.h"
#include "plugins/server_control_verbs.h"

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

namespace server_control {

namespace {

constexpr int kAnswerTimeoutMs = 10000;
constexpr uint16_t kOpRelayError = 0xb203;   // the 0x7203 relay result (console-session.md c3)

}  // namespace

namespace {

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

bool PickU64(const std::vector<std::string> &args, size_t i, uint64_t max, const std::string &usage, uint64_t &out,
             std::ostream &os) {
    if (i >= args.size() || args[i].empty()) {
        os << "usage: " << usage << "\n";
        return false;
    }
    uint64_t v = 0;
    for (char c : args[i]) {
        if (c < '0' || c > '9') {
            os << "error: '" << SafeText(args[i]) << "' is not a non-negative decimal number\nusage: " << usage << "\n";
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

bool PickU16(const std::vector<std::string> &a, size_t i, const std::string &usage, uint16_t &out, std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(a, i, 0xffff, usage, v, os)) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool PickU32(const std::vector<std::string> &a, size_t i, const std::string &usage, uint32_t &out, std::ostream &os) {
    uint64_t v = 0;
    if (!PickU64(a, i, 0xffffffffu, usage, v, os)) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

bool NoExtra(const std::vector<std::string> &a, size_t n, const std::string &usage, std::ostream &os) {
    if (a.size() <= n) return true;
    os << "error: too many arguments\nusage: " << usage << "\n";
    return false;
}

// One request/answer exchange. The handlers hold the shared state, so a handler left registered after the verb returns
// can never touch a destroyed object.
enum class ExchangeResult { Got, NoAnswer, RelayFailed, Closed };

struct AnswerState {
    bool got = false;
    bool relay_failed = false;
    silkroad::net::Packet pkt;
};

ExchangeResult Exchange(Link &link, bool relay, uint16_t body_id, const silkroad::net::Packet &req, uint16_t want,
                        silkroad::net::Packet &answer) {
    auto state = std::make_shared<AnswerState>();
    link.On(want, [state](const silkroad::net::Packet &p) {
        if (!state->got) {
            state->got = true;
            state->pkt = p;
        }
    });
    if (relay) {
        link.On(kOpRelayError, [state](const silkroad::net::Packet &p) {
            if (!state->got) {
                state->got = true;
                state->relay_failed = true;
                state->pkt = p;
            }
        });
    }
    if (relay ? !link.SendToShard(body_id, req) : !link.Send(req)) return ExchangeResult::Closed;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kAnswerTimeoutMs);
    while (!state->got && link.connected() && std::chrono::steady_clock::now() < deadline) {
        link.Pump(20);
    }
    if (!state->got) return link.connected() ? ExchangeResult::NoAnswer : ExchangeResult::Closed;
    answer = state->pkt;
    return state->relay_failed ? ExchangeResult::RelayFailed : ExchangeResult::Got;
}

// Waits for a push without sending anything.
bool WaitPush(Link &link, uint16_t want, silkroad::net::Packet &answer) {
    if (link.TakeUnhandled(want, answer)) return true;   // the push usually lands right after login
    auto state = std::make_shared<AnswerState>();
    link.On(want, [state](const silkroad::net::Packet &p) {
        if (!state->got) {
            state->got = true;
            state->pkt = p;
        }
    });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kAnswerTimeoutMs);
    while (!state->got && link.connected() && std::chrono::steady_clock::now() < deadline) link.Pump(20);
    if (state->got) answer = state->pkt;
    return state->got;
}

// Prints the transport failures Exchange can report; true when the verb must stop (it returns 1).
bool ExplainFailure(ExchangeResult r, uint16_t want, bool json, const char *verb, std::ostream &out) {
    switch (r) {
    case ExchangeResult::Got: return false;
    case ExchangeResult::Closed: Fail(out, json, "server-control", verb, "the session is closed", 1); break;
    case ExchangeResult::NoAnswer:
        Fail(out, json, "server-control", verb,
             Cat("no answer within ", kAnswerTimeoutMs / 1000, " s (", OpcodeText(want), ")"), 1);
        break;
    case ExchangeResult::RelayFailed:
        Fail(out, json, "server-control", verb, "the GlobalManager could not relay the request to that body", 1);
        break;
    }
    return true;
}

Verb Make(const std::string &name, bool writes,
          std::function<int(Link &, const std::vector<std::string> &, std::ostream &)> run) {
    Verb v;
    v.plugin = "server-control";
    v.name = name;
    v.writes = writes;
    v.run = std::move(run);
    return v;
}

// The answers whose handler the export never decompiled: the bytes are shown as they arrive. `verdict` reads the
// GlobalManager's {01 ...} / {02 ...} shape -- the console side of it is CAPTURE_GATED.
int RunRaw(Link &link, const std::vector<std::string> &args, std::ostream &out, const char *verb,
           const silkroad::net::Packet &req, uint16_t want,
           bool (*parse)(const silkroad::net::Packet &, RawAnswer &, std::string &)) {
    const bool json = HasFlag(args, "--json");
    silkroad::net::Packet answer;
    if (ExplainFailure(Exchange(link, false, 0, req, want, answer), want, json, verb, out)) return 1;
    RawAnswer raw;
    std::string why;
    if (!parse(answer, raw, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed ", OpcodeText(want), " answer: ", why), 1);
    }
    const char *verdict = "unknown";
    if (!raw.body.empty() && raw.body[0] == 1) verdict = "ok";
    else if (!raw.body.empty() && raw.body[0] == 2) verdict = "failed";
    // A poll only has to be answered. A command counts as done only when the answer says so.
    const bool poll = want == kOpFacultyAnswer || want == kOpPerfAnswer;
    const bool ok = std::string(verdict) == "ok" || (poll && std::string(verdict) == "unknown");
    if (json) {
        out << "{\"plugin\":\"server-control\",\"verb\":\"" << verb << "\",\"ok\":"
            << (ok ? "true" : "false") << ",\"opcode\":\"" << OpcodeText(want)
            << "\",\"bytes\":" << raw.body.size() << ",\"body\":\"" << Hex(raw.body) << "\",\"verdict\":\"" << verdict
            << "\"}\n";
    } else {
        out << "server-control " << verb << ": " << raw.body.size() << " byte(s) from " << OpcodeText(want) << " ["
            << Hex(raw.body) << "] " << verdict << "\n";
    }
    return ok ? 0 : 1;
}

// `<verb> <id>`: one u16 argument, one raw-answer exchange.
int RunNodeVerb(Link &link, const std::vector<std::string> &args, std::ostream &out, const char *verb,
                const char *what, uint16_t want, bool (*parse)(const silkroad::net::Packet &, RawAnswer &, std::string &),
                silkroad::net::Packet (*build)(uint16_t)) {
    const std::vector<std::string> a = Positional(args);
    const std::string usage = std::string("server-control ") + verb + " <" + what + "-u16>";
    uint16_t id = 0;
    if (!PickU16(a, 0, usage, id, out) || !NoExtra(a, 1, usage, out)) return 2;
    return RunRaw(link, args, out, verb, build(id), want, parse);
}

silkroad::net::Packet BuildKill(uint16_t node_id) { return BuildShutdownRequest(node_id, true); }
silkroad::net::Packet BuildPlainShutdown(uint16_t node_id) { return BuildShutdownRequest(node_id, false); }

int RunFaculty(Link &l, const std::vector<std::string> &a, std::ostream &o) {
    return RunNodeVerb(l, a, o, "faculty", "node-id", kOpFacultyAnswer, &ParseFacultyAnswer, &BuildFacultyPoll);
}
int RunPerf(Link &l, const std::vector<std::string> &a, std::ostream &o) {
    return RunNodeVerb(l, a, o, "perf", "machine-node-id", kOpPerfAnswer, &ParsePerfAnswer, &BuildPerfPoll);
}
int RunLaunch(Link &l, const std::vector<std::string> &a, std::ostream &o) {
    return RunNodeVerb(l, a, o, "launch", "node-id", kOpLaunchAnswer, &ParseLaunchAnswer, &BuildLaunchRequest);
}
int RunShutdown(Link &l, const std::vector<std::string> &a, std::ostream &o) {
    return RunNodeVerb(l, a, o, "shutdown", "node-id", kOpShutdownAnswer, &ParseShutdownAnswer, &BuildPlainShutdown);
}
int RunKill(Link &l, const std::vector<std::string> &a, std::ostream &o) {
    return RunNodeVerb(l, a, o, "kill", "node-id", kOpForcedShutdownAnswer, &ParseForcedShutdownAnswer, &BuildKill);
}

int RunServiceOp(Link &link, const std::vector<std::string> &args, std::ostream &out, bool start) {
    const bool json = HasFlag(args, "--json");
    const char *verb = start ? "start-service" : "stop-service";
    const std::vector<std::string> a = Positional(args);
    const std::string usage = std::string("server-control ") + verb + " <node-id-u16>";
    uint16_t id = 0;
    if (!PickU16(a, 0, usage, id, out) || !NoExtra(a, 1, usage, out)) return 2;
    silkroad::net::Packet answer;
    if (ExplainFailure(Exchange(link, false, 0, BuildServiceStartStop(start, id), kOpServiceAnswer, answer),
                       kOpServiceAnswer, json, verb, out)) {
        return 1;
    }
    ServiceAnswer r;
    std::string why;
    if (!ParseServiceAnswer(answer, r, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xB008 answer: ", why), 1);
    }
    const bool ok = r.first == 1;   // CAPTURE_GATED: see ServiceAnswer
    if (json) {
        out << "{\"plugin\":\"server-control\",\"verb\":\"" << verb << "\",\"ok\":" << (ok ? "true" : "false")
            << ",\"first\":" << unsigned(r.first) << ",\"second\":" << unsigned(r.second) << ",\"third\":"
            << unsigned(r.third) << ",\"node_id\":" << r.node_id << "}\n";
    } else {
        out << "server-control " << verb << ": node " << r.node_id << " bytes " << unsigned(r.first) << " "
            << unsigned(r.second) << " " << unsigned(r.third) << (ok ? " (ok)" : " (failed)") << "\n";
    }
    return ok ? 0 : 1;
}
int RunStartService(Link &l, const std::vector<std::string> &a, std::ostream &o) { return RunServiceOp(l, a, o, true); }
int RunStopService(Link &l, const std::vector<std::string> &a, std::ostream &o) { return RunServiceOp(l, a, o, false); }

// Prints a 0xB010 answer for rename-shard / set-max-user.
int ReportShardData(const char *verb, bool json, const ShardDataAnswer &r, std::ostream &out) {
    if (json) {
        out << "{\"plugin\":\"server-control\",\"verb\":\"" << verb << "\",\"ok\":" << (r.failed() ? "false" : "true")
            << ",\"result\":" << unsigned(r.result);
        if (!r.failed()) {
            out << ",\"shard_id\":" << r.shard_id << ",\"mode\":" << unsigned(r.mode);
            if (r.has_value) {
                if (r.mode == kShardModeName) out << ",\"name\":" << JsonString(r.name);
                else out << ",\"max_user\":" << r.max_user;
            }
        }
        out << "}\n";
    } else if (r.failed()) {
        out << "server-control " << verb << ": change shard data failed\n";
    } else {
        out << "server-control " << verb << ": shard " << r.shard_id << " mode " << unsigned(r.mode);
        if (r.has_value) {
            if (r.mode == kShardModeName) out << " name \"" << SafeText(r.name) << "\"";
            else out << " max user " << r.max_user;
        }
        out << "\n";
    }
    return r.failed() ? 1 : 0;
}

int RunShardData(Link &link, const std::vector<std::string> &args, std::ostream &out, const char *verb,
                 const silkroad::net::Packet &req) {
    const bool json = HasFlag(args, "--json");
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, Cat("the name is longer than ", kSmcMaxShardNameBytes, " bytes (retail: \"max shard name is 16 byte\")"), 2);
    }
    silkroad::net::Packet answer;
    if (ExplainFailure(Exchange(link, false, 0, req, kOpShardDataAnswer, answer), kOpShardDataAnswer, json, verb, out)) {
        return 1;
    }
    ShardDataAnswer r;
    std::string why;
    if (!ParseShardDataAnswer(answer, r, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xB010 answer: ", why), 1);
    }
    return ReportShardData(verb, json, r, out);
}

int RunRenameShard(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const std::string usage = "server-control rename-shard <shard-id-u16> <name>   (name <= 16 bytes)";
    uint16_t shard = 0;
    if (!PickU16(a, 0, usage, shard, out)) return 2;
    if (a.size() < 2) {
        out << "usage: " << usage << "\n";
        return 2;
    }
    if (!NoExtra(a, 2, usage, out)) return 2;
    const auto req = BuildShardNameChange(shard, a[1]);
    return RunShardData(link, args, out, "rename-shard", req ? *req : silkroad::net::Packet{});
}

int RunSetMaxUser(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const std::string usage = "server-control set-max-user <shard-id-u16> <max-user-u16>";
    uint16_t shard = 0, value = 0;
    if (!PickU16(a, 0, usage, shard, out) || !PickU16(a, 1, usage, value, out) || !NoExtra(a, 2, usage, out)) return 2;
    return RunShardData(link, args, out, "set-max-user", BuildShardMaxUser(shard, value));
}

int RunSetServiceType(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    const std::string usage = "server-control set-service-type <shard-id-u16> <0 operating|1 hidden|2 examine>";
    uint16_t shard = 0;
    uint64_t type = 0;
    if (!PickU16(a, 0, usage, shard, out) || !PickU64(a, 1, kTypeExamine, usage, type, out) ||
        !NoExtra(a, 2, usage, out)) {
        return 2;
    }
    return RunRaw(link, args, out, "set-service-type", BuildServiceTypeChange(shard, static_cast<uint8_t>(type)),
                  kOpServiceTypeAnswer, &ParseServiceTypeAnswer);
}

int RunRefreshArticle(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const std::vector<std::string> a = Positional(args);
    if (!NoExtra(a, 0, "server-control refresh-article", out)) return 2;
    return RunRaw(link, args, out, "refresh-article", BuildRefreshArticle(), kOpArticleAnswer, &ParseArticleAnswer);
}

int RunRefreshFranchise(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    if (!NoExtra(a, 0, "server-control refresh-franchise-ip", out)) return 2;
    silkroad::net::Packet answer;
    if (ExplainFailure(Exchange(link, false, 0, BuildRefreshFranchiseIp(), kOpFranchiseAnswer, answer),
                       kOpFranchiseAnswer, json, "refresh-franchise-ip", out)) {
        return 1;
    }
    FranchiseAnswer r;
    std::string why;
    if (!ParseFranchiseAnswer(answer, r, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xB205 answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"server-control\",\"verb\":\"refresh-franchise-ip\",\"ok\":" << (r.ok() ? "true" : "false")
            << ",\"result\":" << unsigned(r.result);
        if (r.ok()) out << ",\"count\":" << r.count;
        out << "}\n";
    } else if (r.ok()) {
        out << "server-control refresh-franchise-ip: refreshed, count " << r.count << "\n";
    } else {
        out << "server-control refresh-franchise-ip: failed (result " << unsigned(r.result) << ")\n";
    }
    return r.ok() ? 0 : 1;
}

int RunShardServices(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    if (!NoExtra(a, 0, "server-control shard-services", out)) return 2;
    silkroad::net::Packet answer;
    if (ExplainFailure(Exchange(link, false, 0, BuildShardServiceListRequest(), kOpShardServiceListAnswer, answer),
                       kOpShardServiceListAnswer, json, "shard-services", out)) {
        return 1;
    }
    ShardServiceList r;
    std::string why;
    if (!ParseShardServiceList(answer, r, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xB012 answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"server-control\",\"verb\":\"shard-services\",\"ok\":" << (r.failed() ? "false" : "true")
            << ",\"result\":" << unsigned(r.result) << ",\"shards\":[";
        for (size_t i = 0; i < r.entries.size(); ++i) {
            if (i) out << ",";
            out << "{\"shard_id\":" << r.entries[i].shard_id << ",\"service_type\":" << unsigned(r.entries[i].service_type)
                << "}";
        }
        out << "]}\n";
    } else if (r.failed()) {
        out << "server-control shard-services: query shard service type failed\n";
    } else {
        out << "server-control shard-services: " << r.entries.size() << " shard(s)\n";
        for (const ShardServiceEntry &e : r.entries) {
            out << "  shard " << e.shard_id << " service type " << unsigned(e.service_type) << "\n";
        }
    }
    return r.failed() ? 1 : 0;
}

int RunTopology(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    if (!NoExtra(a, 0, "server-control topology", out)) return 2;
    silkroad::net::Packet push;
    if (!WaitPush(link, kOpTopologyPush, push)) {
        ExplainFailure(link.connected() ? ExchangeResult::NoAnswer : ExchangeResult::Closed, kOpTopologyPush, json,
                       "topology", out);
        return 1;
    }
    RawAnswer raw;
    std::string why;
    ParseTopologyPush(push, raw, why);
    if (json) {
        out << "{\"plugin\":\"server-control\",\"verb\":\"topology\",\"ok\":true,\"opcode\":\"0x2005\",\"bytes\":"
            << raw.body.size() << ",\"body\":\"" << Hex(raw.body) << "\"}\n";
    } else {
        out << "server-control topology: " << raw.body.size() << " byte(s) from 0x2005 [" << Hex(raw.body) << "]\n";
    }
    return 0;
}

// `suspect-*`: relayed 0x4014 -> 0x8014.
int RunSuspect(Link &link, const std::vector<std::string> &args, std::ostream &out, const char *verb,
               uint32_t command) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const bool show = command == kSuspectShow;
    const std::string usage = std::string("server-control ") + verb + " <shard-body-id-u16>" +
                              (show ? "" : " <jid-u32> [<jid-u32> ...]");
    uint16_t body = 0;
    if (!PickU16(a, 0, usage, body, out)) return 2;
    std::vector<uint32_t> jids;
    if (show) {
        if (!NoExtra(a, 1, usage, out)) return 2;
    } else {
        if (a.size() < 2) {
            out << "usage: " << usage << "\n";
            return 2;
        }
        for (size_t i = 1; i < a.size(); ++i) {
            uint32_t jid = 0;
            if (!PickU32(a, i, usage, jid, out)) return 2;
            jids.push_back(jid);
        }
    }
    const silkroad::net::Packet req = BuildSuspectUserRequest(command, jids);
    if (req.opcode == 0) {
        return Fail(out, json, nullptr, nullptr, "too many jids for one frame", 2);
    }
    silkroad::net::Packet answer;
    if (ExplainFailure(Exchange(link, true, body, req, kOpSuspectUserAnswer, answer), kOpSuspectUserAnswer, json, verb,
                       out)) {
        return 1;
    }
    SuspectUserAnswer r;
    std::string why;
    if (!ParseSuspectUserAnswer(answer, r, why)) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0x8014 answer: ", why), 1);
    }
    if (json) {
        out << "{\"plugin\":\"server-control\",\"verb\":\"" << verb << "\",\"ok\":" << (r.failed() ? "false" : "true")
            << ",\"first\":" << r.first << ",\"shard_id\":" << r.shard_id << ",\"status\":" << r.status
            << ",\"count\":" << r.count << ",\"jids\":[";
        for (size_t i = 0; i < r.jids.size(); ++i) out << (i ? "," : "") << r.jids[i];
        out << "]}\n";
    } else if (r.failed()) {
        out << "server-control " << verb << ": failed to investigate suspect user (shard " << r.shard_id << ")\n";
    } else {
        out << "server-control " << verb << ": shard " << r.shard_id << " status " << r.status << " count " << r.count
            << "\n";
        for (uint32_t jid : r.jids) out << "  jid " << jid << "\n";
    }
    return r.failed() ? 1 : 0;
}
int RunSuspectShow(Link &l, const std::vector<std::string> &a, std::ostream &o) {
    return RunSuspect(l, a, o, "suspect-show", kSuspectShow);
}
int RunSuspectRegister(Link &l, const std::vector<std::string> &a, std::ostream &o) {
    return RunSuspect(l, a, o, "suspect-register", kSuspectRegister);
}
int RunSuspectUnregister(Link &l, const std::vector<std::string> &a, std::ostream &o) {
    return RunSuspect(l, a, o, "suspect-unregister", kSuspectUnregister);
}

}  // namespace

void RegisterServerControlVerbs() {
    RegisterVerb(Make("faculty", false, RunFaculty));
    RegisterVerb(Make("perf", false, RunPerf));
    RegisterVerb(Make("shard-services", false, RunShardServices));
    RegisterVerb(Make("topology", false, RunTopology));
    RegisterVerb(Make("suspect-show", false, RunSuspectShow));
    RegisterVerb(Make("launch", true, RunLaunch));
    RegisterVerb(Make("shutdown", true, RunShutdown));
    RegisterVerb(Make("kill", true, RunKill));
    RegisterVerb(Make("start-service", true, RunStartService));
    RegisterVerb(Make("stop-service", true, RunStopService));
    RegisterVerb(Make("rename-shard", true, RunRenameShard));
    RegisterVerb(Make("set-max-user", true, RunSetMaxUser));
    RegisterVerb(Make("set-service-type", true, RunSetServiceType));
    RegisterVerb(Make("refresh-article", true, RunRefreshArticle));
    RegisterVerb(Make("refresh-franchise-ip", true, RunRefreshFranchise));
    RegisterVerb(Make("suspect-register", true, RunSuspectRegister));
    RegisterVerb(Make("suspect-unregister", true, RunSuspectUnregister));
}

}  // namespace server_control

}  // namespace silkroad::smc