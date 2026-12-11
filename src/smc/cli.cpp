#include "smc/cli.h"

#include "silkroad/net/connector.h"
#include "smc/text_safe.h"

#include <cstdlib>
#include <map>
#include <ostream>
#include <sstream>

namespace smc {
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
// argument helper) is held, so a usage failure (exit 2) can be re-emitted as the Fail JSON object instead.
class JsonGate : public std::streambuf {
public:
    explicit JsonGate(std::ostream &dst) : dst_(dst) {}
    const std::string &held() const { return held_; }
    void FlushHeld() {
        dst_ << held_;
        held_.clear();
    }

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
    case LoginError::BadCredentials: return "login refused: bad user name or password";
    case LoginError::DbError: return "login refused: the GlobalManager reported a database error";
    case LoginError::Version: return "login refused: console version rejected";
    case LoginError::Timeout: return "login timed out";
    case LoginError::Transport: return "connection lost during login";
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
}

// Exit 2. Plain: the error then the usage banner. --json: the Fail object only.
int Usage(std::ostream &out, const std::string &why, bool json, const char *plugin = "", const char *verb = "") {
    if (json) return Fail(out, true, plugin, verb, why.empty() ? "usage" : why, 2);
    if (!why.empty()) out << "error: " << why << "\n";
    out << "usage: SmcConsole --gm <host:port> --user <u> --pass-env <VAR> <plugin> <verb> [args] [--yes] [--json]\n";
    return 2;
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
    std::string gm, user, pass_env;
    bool yes = false, json = false;
    for (int i = 1; i < argc; ++i) if (std::string(argv[i]) == "--json") json = true;   // errors below honour it
    std::vector<std::string> words;   // plugin, verb, verb args
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto value = [&](std::string &dst) {
            if (i + 1 >= argc) return false;
            dst = argv[++i];
            return true;
        };
        if (a == "--gm") { if (!value(gm)) return Usage(out, "--gm needs a value", json); }
        else if (a == "--user") { if (!value(user)) return Usage(out, "--user needs a value", json); }
        else if (a == "--pass-env") { if (!value(pass_env)) return Usage(out, "--pass-env needs a variable name", json); }
        else if (a == "--yes") yes = true;
        else if (a == "--json") json = true;
        else if (a.size() > 2 && a.compare(0, 2, "--") == 0) return Usage(out, "unknown option " + a, json);
        else words.push_back(a);
    }
    if (words.empty()) return Usage(out, "missing <plugin>", json);
    const std::string plugin = words[0];
    std::vector<const Verb *> of_plugin;
    for (const auto &v : Registry()) if (v.plugin == plugin) of_plugin.push_back(&v);
    if (of_plugin.empty()) {
        std::string why = "unknown plugin '" + plugin + "'. plugins:";
        std::map<std::string, int> seen;
        for (const auto &v : Registry()) if (!seen[v.plugin]++) why += " " + v.plugin;
        return Fail(out, json, plugin.c_str(), "", why, 2);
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
        std::string why = "unknown verb '" + verb_name + "' for plugin '" + plugin + "'. verbs:";
        for (const Verb *v : of_plugin) why += " " + v->name + (v->writes ? "(write)" : "");
        return Fail(out, json, plugin.c_str(), verb_name.c_str(), why, 2);
    }
    if (verb->writes && !yes) return Usage(out, "'" + plugin + " " + verb_name + "' changes server state; pass --yes to run it", json, plugin.c_str(), verb_name.c_str());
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
    // A verb returns 0 = ok, 2 = bad argument (usage), anything else = failure (exit 1). With --json the usage
    // text a verb printed is held back and re-emitted as the Fail object; JSON lines pass through live.
    const auto body = [&](Link &link) {
        int rc;
        if (json) {
            JsonGate gate(out);
            std::ostream gated(&gate);
            rc = verb->run(link, args, gated);
            gated.flush();
            std::string text = gate.held();
            if (rc == 2 && !text.empty()) {
                while (!text.empty() && text.back() == '\n') text.pop_back();
                if (text.compare(0, 7, "error: ") == 0) text.erase(0, 7);
                Fail(out, true, plugin.c_str(), verb_name.c_str(), text, 2);
            } else {
                gate.FlushHeld();
            }
        } else {
            rc = verb->run(link, args, out);
        }
        return rc == 0 ? 0 : (rc == 2 ? 2 : 1);
    };
    return Opener() ? Opener()(host, port, user, pw, out, body) : DefaultOpen(host, port, user, pw, out, body);
}

} // namespace smc
