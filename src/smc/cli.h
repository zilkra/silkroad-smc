#pragma once

#include "smc/link.h"

#include <functional>
#include <iosfwd>
#include <string>
#include <vector>

namespace smc {

// One CLI verb of one retail SMC plugin. `run` gets a logged-in Link, the verb's own arguments (the
// words after <plugin> <verb>, with --yes removed; --json stays in so the verb formats its own output,
// see HasFlag) and the output stream. Return 0 = success, 1 = runtime/protocol failure.
struct Verb {
    std::string plugin, name;
    bool writes = false;   // changes server state: refused (exit 2) unless --yes is given
    std::function<int(Link &, const std::vector<std::string> &args, std::ostream &out)> run;
};

// One failure line, plain or JSON: `error: <why>` or {"plugin":..,"verb":..,"ok":false,"error":..}. Returns `code`
// (2 = usage, 1 = transport or refusal).
// A null plugin/verb means "the verb RunCli is running". The one place every plugin reports a transport or usage error.
int Fail(std::ostream &out, bool json, const char *plugin, const char *verb, const std::string &why, int code);

// Add (or replace, same plugin + name) a verb. Plugin tasks call this from Register<Plugin>Verbs().
void RegisterVerb(Verb verb);

inline bool HasFlag(const std::vector<std::string> &args, const std::string &flag) {
    for (const auto &a : args) if (a == flag) return true;
    return false;
}

// SmcConsole --gm <host:port> --user <u> --pass-env <VAR> <plugin> <verb> [args] [--yes] [--json]
// Exit: 0 success, 1 runtime/protocol failure (login refused, timeout, verb failure), 2 usage error (a verb
// returns 2 for a bad argument; --json output of such a failure is rewritten to the Fail JSON shape).
int RunCli(int argc, char **argv, std::ostream &out);

// Test seam: how RunCli reaches the GlobalManager. Called only after the arguments validated and the
// password was read; it must connect, log in, and run `body` with the Link, returning body's code
// (or 1 when it cannot connect / log in). The default opens a TCP Connector. Pass nullptr to restore it.
using SessionOpener = std::function<int(const std::string &host, unsigned port, const std::string &user,
                                        const std::string &pass, std::ostream &out,
                                        const std::function<int(Link &)> &body)>;
void SetSessionOpener(SessionOpener opener);

} // namespace smc
