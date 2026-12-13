#include "cli.h"

#include "silkroad/net/connector.h"
#include "text_safe.h"
#include "silkroad/smc/version.h"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <map>
#include <ostream>
#include <sstream>

namespace silkroad::smc {
namespace {

std::string GetEnvValue(const std::string &name) {
#ifdef _WIN32
    char *buf = nullptr;
    size_t len = 0;
    std::string v;
    if (_dupenv_s(&buf, &len, name.c_str()) == 0 && buf) v = buf;
    std::free(buf);
    return v;
#else
    const char *e = std::getenv(name.c_str());
    return e ? e : "";
#endif
}

// --json verb output: lines that start with '{' pass straight through; anything else (a usage message from an
// argument helper) is held, so a failure can be re-emitted as the Fail JSON object instead.
class JsonGate : public std::streambuf {
public:
    explicit JsonGate(std::ostream &dst) : dst_(dst) {}
    const std::string &held() const { return held_; }

protected:
    int_type overflow(int_type ch) override {
        if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
        const char c = traits_type::to_char_type(ch);
        if (at_start_) {
            at_start_ = false;
            passing_ = (c == '{');
        }
        if (passing_) dst_.put(c);
        else held_.push_back(c);
        if (c == '\n') at_start_ = true;
        return ch;
    }

private:
    std::ostream &dst_;
    std::string held_;
    bool at_start_ = true;
    bool passing_ = false;
};

// The verb RunCli is running: a Fail call that passes no plugin/verb reports under it.
std::string &CurrentPlugin() { static std::string v; return v; }
std::string &CurrentVerb() { static std::string v; return v; }

bool &JsonMode() {   // set by RunCli: the default session opener reports login failures in the same format
    static bool json = false;
    return json;
}

std::vector<Verb> &Registry() {
    static std::vector<Verb> verbs;
    return verbs;
}

SessionOpener &Opener() {
    static SessionOpener opener;
    return opener;
}

const char *LoginErrorText(LoginError e) {
    switch (e) {
    case LoginError::BadCredentials: return "login refused: invalid user info (bad user name or password)";
    case LoginError::DbError: return "login refused: server internal error (the GlobalManager could not run the login query)";
    case LoginError::AccessDenied: return "login refused: access denied (the account may not use the console)";
    case LoginError::Version: return "login refused: console version rejected";
    case LoginError::Timeout: return "login timed out";
    case LoginError::Transport: return "connection lost during login";
    case LoginError::UnsupportedTarget: return "this game build is not supported yet";
    case LoginError::None: break;
    }
    return "ok";
}

// Default: a TCP connection to the GlobalManager, a console login, then the verb.
int DefaultOpen(const std::string &host, unsigned port, const std::string &user, const std::string &pass,
                std::ostream &out, const std::function<int(Link &)> &body) {
    silkroad::net::Connector conn;
    if (!conn.Connect(host.c_str(), static_cast<uint16_t>(port))) {
        return Fail(out, JsonMode(), "session", "login", "cannot connect to " + host + ":" + std::to_string(port), 1);
    }
    Link link(conn);
    const LoginError err = link.Login(user, pass, 10000);
    if (err != LoginError::None) {
        return Fail(out, JsonMode(), "session", "login", LoginErrorText(err), 1);
    }
    const int rc = body(link);
    conn.Close();
    return rc;
}

// Wait up to timeout_ms for one frame of `opcode`; `request` (when it has an opcode) is sent first.
bool RequestAndWait(Link &link, const silkroad::net::Packet *request, uint16_t opcode, int timeout_ms, silkroad::net::Packet &out) {
    bool got = false;
    if (link.TakeUnhandled(opcode, out)) return true;   // already arrived (the 0xB002 right after login)
    HandlerScope scope(link);
    scope.Add(opcode);
    link.On(opcode, [&](const silkroad::net::Packet &p) {
        if (!got) {
            got = true;
            out = p;
        }
    });
    if (request && !link.Send(*request)) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!got && link.connected() && std::chrono::steady_clock::now() < deadline) link.Pump(20);
    return got;
}

constexpr int kSessionAnswerMs = 10000;

// `session users`: one 0x7204 poll, the 0xB204 answer. Retail sends this poll on a 1666 ms timer (SMC.exe FUN_00423b80).
int RunSessionUsers(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const silkroad::net::Packet req = BuildUserPollRequest();
    silkroad::net::Packet answer;
    if (!RequestAndWait(link, &req, kOpUserPoll, kSessionAnswerMs, answer)) {
        return Fail(out, json, nullptr, nullptr, "no 0xB204 answer within 10 s", 1);
    }
    UserPoll poll;
    std::string why;
    if (!ParseUserPoll(answer, poll, why)) return Fail(out, json, nullptr, nullptr, "malformed 0xB204: " + why, 1);
    if (json) {
        out << "{\"plugin\":\"session\",\"verb\":\"users\",\"ok\":true,\"b0\":" << unsigned(poll.b0)
            << ",\"total\":" << poll.total << ",\"second\":" << poll.second << ",\"third\":" << poll.third
            << ",\"shards\":[";
        for (size_t i = 0; i < poll.shards.size(); ++i) {
            out << (i ? "," : "") << "{\"id\":" << poll.shards[i].id << ",\"users\":" << poll.shards[i].users << "}";
        }
        out << "]}\n";
        return 0;
    }
    out << "concurrent users: total " << poll.total << ", second " << poll.second << ", third " << poll.third
        << " (leading byte " << unsigned(poll.b0) << ")\n";
    for (const UserPoll::Shard &sh : poll.shards) out << "  shard " << sh.id << ": " << sh.users << " user(s)\n";
    return 0;
}

// `session architecture`: the 0xB002 record lists the GlobalManager sends after login (asked again when it did not arrive).
int RunSessionArchitecture(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const silkroad::net::Packet req = BuildArchitectureRequest();
    silkroad::net::Packet answer;
    if (!RequestAndWait(link, &req, kOpArchitecture, kSessionAnswerMs, answer)) {
        return Fail(out, json, nullptr, nullptr, "no 0xB002 answer within 10 s", 1);
    }
    Architecture arch;
    std::string why;
    if (!ParseArchitecture(answer, arch, why)) return Fail(out, json, nullptr, nullptr, "malformed 0xB002: " + why, 1);
    if (json) {
        out << "{\"plugin\":\"session\",\"verb\":\"architecture\",\"ok\":true,\"lists\":[";
        for (size_t i = 0; i < kArchitectureListCount; ++i) out << (i ? "," : "") << arch.lists[i].size();
        out << "],\"shards\":[";
        const std::vector<uint16_t> ids = arch.ShardIds();
        for (size_t i = 0; i < ids.size(); ++i) out << (i ? "," : "") << ids[i];
        out << "]}\n";
        return 0;
    }
    for (size_t i = 0; i < kArchitectureListCount; ++i) {
        out << "list " << i << ": " << arch.lists[i].size() << " record(s) of " << kArchitectureRecordSize[i] << " bytes\n";
    }
    for (uint16_t id : arch.ShardIds()) out << "shard " << id << "\n";
    return 0;
}

std::string ServerStateText(uint32_t state) {
    switch (state) {
    case kServerOffline: return "offline";
    case kServerStandby: return "standby";
    case kServerOperating: return "operating";
    case kServerClosed: return "closed";
    default: return "state " + std::to_string(state);
    }
}

// `session servers`: the server processes with the ids other verbs ask for. Never prints a raw record: the shard records
// have fields for the database connection strings.
int RunSessionServers(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const silkroad::net::Packet req = BuildArchitectureRequest();
    silkroad::net::Packet answer;
    if (!RequestAndWait(link, &req, kOpArchitecture, kSessionAnswerMs, answer)) {
        return Fail(out, json, nullptr, nullptr, "no 0xB002 answer within 10 s", 1);
    }
    Architecture arch;
    std::string why;
    if (!ParseArchitecture(answer, arch, why)) return Fail(out, json, nullptr, nullptr, "malformed 0xB002: " + why, 1);
    const std::vector<ServerProcess> servers = arch.Servers();
    const std::vector<ShardInfo> shards = arch.Shards();
    if (json) {
        out << "{\"plugin\":\"session\",\"verb\":\"servers\",\"ok\":true,\"servers\":[";
        for (size_t i = 0; i < servers.size(); ++i) {
            const ServerProcess &s = servers[i];
            out << (i ? "," : "") << "{\"id\":" << s.id << ",\"program\":" << JsonString(s.program) << ",\"port\":" << s.port
                << ",\"shard\":" << s.shard_id << ",\"certifier\":" << s.certifier_id << ",\"state\":" << s.state
                << ",\"stateText\":" << JsonString(ServerStateText(s.state)) << "}";
        }
        out << "],\"shards\":[";
        for (size_t i = 0; i < shards.size(); ++i) {
            const ShardInfo &s = shards[i];
            out << (i ? "," : "") << "{\"id\":" << s.id << ",\"name\":" << JsonString(s.name) << ",\"shardManager\":"
                << s.shard_manager_id << ",\"users\":" << s.users << ",\"maxUsers\":" << s.max_users << "}";
        }
        out << "]}\n";
        return 0;
    }
    out << "server processes (the id is the body id or node id of the other commands):\n";
    for (const ServerProcess &s : servers) {
        out << "  id " << s.id << ": " << (s.program.empty() ? "unknown program" : SafeText(s.program)) << ", port " << s.port;
        if (s.shard_id != 0) out << ", shard " << s.shard_id;
        out << ", " << ServerStateText(s.state) << "\n";
    }
    for (const ShardInfo &s : shards) {
        out << "shard " << s.id << " (" << SafeText(s.name) << "): use body id " << s.shard_manager_id << ", " << s.users << " of "
            << s.max_users << " users\n";
    }
    return 0;
}

void RegisterBuiltins() {
    static bool done = false;
    if (done) return;
    done = true;
    Verb ping;
    ping.plugin = "session";
    ping.name = "ping";
    ping.writes = false;
    ping.run = [](Link &, const std::vector<std::string> &args, std::ostream &out) {
        out << (HasFlag(args, "--json") ? "{\"ok\":true}" : "ok") << "\n";
        return 0;
    };
    RegisterVerb(std::move(ping));
    Verb users;
    users.plugin = "session";
    users.name = "users";
    users.writes = false;
    users.run = RunSessionUsers;
    RegisterVerb(std::move(users));
    Verb architecture;
    architecture.plugin = "session";
    architecture.name = "architecture";
    architecture.writes = false;
    architecture.run = RunSessionArchitecture;
    RegisterVerb(std::move(architecture));
    Verb servers;
    servers.plugin = "session";
    servers.name = "servers";
    servers.writes = false;
    servers.run = RunSessionServers;
    RegisterVerb(std::move(servers));
}

// Exit 2. Plain: the error then the usage banner. --json: the Fail object only.
int Usage(std::ostream &out, const std::string &why, bool json, const char *plugin = "", const char *verb = "") {
    if (json) return Fail(out, true, plugin, verb, why.empty() ? "usage" : why, 2);
    if (!why.empty()) out << "error: " << why << "\n";
    out << "usage: smc --gm <host:port> --user <u> --pass-env <VAR> <plugin> <verb> [args] [--yes] [--json]\n"
           "       smc help                  list every plugin and verb\n"
           "       smc <plugin> help         list the verbs of one plugin\n"
           "       smc --version\n";
    return 2;
}

// `smc help`: every plugin with its verbs. Verbs that change server state are marked (write).
void PrintHelp(std::ostream &out) {
    out << "usage: smc --gm <host:port> --user <u> --pass-env <VAR> <plugin> <verb> [args] [--yes] [--json]\n"
           "A verb marked (write) changes server state and is refused unless --yes is given.\n"
           "Run `smc <plugin> help` for one plugin. Arguments are listed in docs/usage.md.\n\n";
    std::map<std::string, std::vector<const Verb *>> by_plugin;
    for (const auto &v : Registry()) by_plugin[v.plugin].push_back(&v);
    for (const auto &entry : by_plugin) {
        out << entry.first << ":";
        for (const Verb *v : entry.second) out << " " << v->name << (v->writes ? "(write)" : "");
        out << "\n";
    }
}

// `smc <plugin> help`: one verb per line.
void PrintPluginHelp(std::ostream &out, const std::string &plugin) {
    out << plugin << " verbs:\n";
    for (const auto &v : Registry()) {
        if (v.plugin == plugin) out << "  " << v.name << (v.writes ? "  (write: needs --yes)" : "") << "\n";
    }
}

} // namespace

int Fail(std::ostream &out, bool json, const char *plugin, const char *verb, const std::string &why, int code) {
    if (json) {
        out << "{\"plugin\":" << JsonString(plugin ? plugin : CurrentPlugin()) << ",\"verb\":"
            << JsonString(verb ? verb : CurrentVerb())
            << ",\"ok\":false,\"error\":" << JsonString(why) << "}\n";
    } else {
        out << "error: " << why << "\n";
    }
    return code;
}

void RegisterVerb(Verb verb) {
    for (auto &v : Registry()) {
        if (v.plugin == verb.plugin && v.name == verb.name) { v = std::move(verb); return; }
    }
    Registry().push_back(std::move(verb));
}

void SetSessionOpener(SessionOpener opener) { Opener() = std::move(opener); }

int RunCli(int argc, char **argv, std::ostream &out) {
    RegisterBuiltins();
    std::string gm, user, pass_env, target = "vsro";
    bool yes = false, json = false;
    int options_end = argc;   // a lone "--" ends the options
    for (int i = 1; i < argc && options_end == argc; ++i) if (std::string(argv[i]) == "--") options_end = i;
    for (int i = 1; i < options_end; ++i) if (std::string(argv[i]) == "--json") json = true;   // errors below honour it
    for (int i = 1; i < options_end; ++i) {
        if (std::string(argv[i]) == "--version") {
            out << "smc " << Version() << "\n";
            return 0;
        }
        if (std::string(argv[i]) == "--help") {
            PrintHelp(out);
            return 0;
        }
    }
    std::vector<std::string> words;   // plugin, verb, verb args
    std::vector<std::string> verb_options;   // options that only a verb can know
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (i == options_end) continue;
        if (i > options_end) {
            words.push_back(a);
            continue;
        }
        auto value = [&](std::string &dst) {
            if (i + 1 >= options_end) return false;
            dst = argv[++i];
            return true;
        };
        if (a == "--gm") { if (!value(gm)) return Usage(out, "--gm needs a value", json); }
        else if (a == "--user") { if (!value(user)) return Usage(out, "--user needs a value", json); }
        else if (a == "--pass-env") { if (!value(pass_env)) return Usage(out, "--pass-env needs a variable name", json); }
        else if (a == "--target") { if (!value(target)) return Usage(out, "--target needs a value", json); }
        else if (a == "--yes") yes = true;
        else if (a == "--json") json = true;
        else if (a.size() > 2 && a.compare(0, 2, "--") == 0) verb_options.push_back(a);
        else words.push_back(a);
    }
    const auto unknown_option = [&](const std::string &option) {   // without a glued-on value, which may be a secret
        return Usage(out, "unknown option " + option.substr(0, option.find('=')) +
                     " (put \"--\" before a text that starts with dashes)", json);
    };
    if (words.size() < 2 && !verb_options.empty()) return unknown_option(verb_options[0]);
    if (words.empty()) return Usage(out, "missing <plugin>", json);
    if (words[0] == "help" || words[0] == "-h") {
        PrintHelp(out);
        return 0;
    }
    const std::string plugin = words[0];
    std::vector<const Verb *> of_plugin;
    for (const auto &v : Registry()) if (v.plugin == plugin) of_plugin.push_back(&v);
    if (of_plugin.empty()) {
        if (!verb_options.empty()) return unknown_option(verb_options[0]);   // the word may be its value
        std::string why = "unknown plugin '" + plugin + "'. plugins:";
        std::map<std::string, int> seen;
        for (const auto &v : Registry()) if (!seen[v.plugin]++) why += " " + v.plugin;
        return Fail(out, json, plugin.c_str(), "", why, 2);
    }
    if (words.size() == 2 && words[1] == "help") {
        PrintPluginHelp(out, plugin);
        return 0;
    }
    if (words.size() < 2) {
        std::string why = "missing <verb> for plugin '" + plugin + "'. verbs:";
        for (const Verb *v : of_plugin) why += " " + v->name;
        return Fail(out, json, plugin.c_str(), "", why, 2);
    }
    const std::string verb_name = words[1];
    std::vector<std::string> args(words.begin() + 2, words.end());
    if (json) args.push_back("--json");
    const Verb *verb = nullptr;
    for (const Verb *v : of_plugin) if (v->name == verb_name) verb = v;
    if (!verb) {
        if (!verb_options.empty()) return unknown_option(verb_options[0]);
        std::string why = "unknown verb '" + verb_name + "' for plugin '" + plugin + "'. verbs:";
        for (const Verb *v : of_plugin) why += " " + v->name + (v->writes ? "(write)" : "");
        return Fail(out, json, plugin.c_str(), verb_name.c_str(), why, 2);
    }
    for (const std::string &option : verb_options) {
        if (!HasFlag(verb->flags, option)) return unknown_option(option);
        args.push_back(option);
    }
    if (!verb->writes) {
        for (const std::string &a : args) {
            // The GlobalManager puts these texts between quotes in a database command ("exec _QueryUser '%s'").
            if (a.find('\'') != std::string::npos) {
                return Usage(out, "a ' is not allowed in the arguments of a read command", json, plugin.c_str(), verb_name.c_str());
            }
        }
    }
    if (verb->writes && !yes) return Usage(out, "'" + plugin + " " + verb_name + "' changes server state; pass --yes to run it", json, plugin.c_str(), verb_name.c_str());
    if (target == "isro-r") return Usage(out, "--target isro-r is not supported yet", json, plugin.c_str(), verb_name.c_str());
    if (target != "vsro") return Usage(out, "--target must be vsro", json, plugin.c_str(), verb_name.c_str());
    if (gm.empty() || user.empty() || pass_env.empty()) return Usage(out, "--gm, --user and --pass-env are required", json);
    const size_t colon = gm.rfind(':');
    unsigned port = 0;
    if (colon == std::string::npos || colon == 0 || colon + 1 >= gm.size()) return Usage(out, "--gm must be host:port", json);
    for (size_t i = colon + 1; i < gm.size(); ++i) {
        if (gm[i] < '0' || gm[i] > '9' || (port = port * 10 + (gm[i] - '0')) > 65535) return Usage(out, "--gm port is not a number 1-65535", json);
    }
    if (port == 0) return Usage(out, "--gm port is not a number 1-65535", json);
    const std::string host = gm.substr(0, colon);
    const std::string pw = GetEnvValue(pass_env);
    if (pw.empty()) return Usage(out, "environment variable " + pass_env + " is unset or empty", json);

    JsonMode() = json;
    CurrentPlugin() = plugin;
    CurrentVerb() = verb_name;
    // A verb returns 0 = ok, 2 = bad argument (usage), anything else = failure (exit 1). With --json the plain
    // text of a failed verb is held back and re-emitted as the Fail object; JSON lines pass through live.
    const auto body = [&](Link &link) {
        int rc;
        if (json) {
            JsonGate gate(out);
            std::ostream gated(&gate);
            rc = verb->run(link, args, gated);
            gated.flush();
            std::string text = gate.held();
            if (rc != 0 && !text.empty()) {
                while (!text.empty() && text.back() == '\n') text.pop_back();
                if (text.compare(0, 7, "error: ") == 0) text.erase(0, 7);
                Fail(out, true, plugin.c_str(), verb_name.c_str(), text, rc == 2 ? 2 : 1);
            } else {
                std::cerr << text;   // notes of a verb that worked are not JSON
            }
        } else {
            rc = verb->run(link, args, out);
        }
        return rc == 0 ? 0 : (rc == 2 ? 2 : 1);
    };
    return Opener() ? Opener()(host, port, user, pw, out, body) : DefaultOpen(host, port, user, pw, out, body);
}

} // namespace silkroad::smc
