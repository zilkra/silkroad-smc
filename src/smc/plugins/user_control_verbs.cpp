// user_control: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in user_control.cpp.

#include "smc/plugins/user_control.h"
#include "smc/plugins/user_control_verbs.h"

#include "smc/cli.h"
#include "smc/link.h"
#include "smc/text_safe.h"

#include <chrono>
#include <cstdint>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace smc {

namespace user_control {

namespace {

constexpr int64_t kMaxWatchSeconds = 86400;

// The verb's own arguments without the "--json" flag RunCli appends.
std::vector<std::string> Positional(const std::vector<std::string> &args) {
    std::vector<std::string> out;
    for (const std::string &a : args) {
        if (a != "--json") out.push_back(a);
    }
    return out;
}

// A 16-byte client IP field printed as the C string retail shows (it stops at the first NUL inside the field).
std::string IpText(const std::string &raw) {
    const size_t nul = raw.find('\0');
    return nul == std::string::npos ? raw : raw.substr(0, nul);
}

bool PickSeconds(const std::vector<std::string> &args, size_t i, const char *usage, uint64_t &out,
                 std::ostream &os) {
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
        if (v > static_cast<uint64_t>(kMaxWatchSeconds)) {
            os << "error: " << args[i] << " is beyond " << kMaxWatchSeconds << " seconds\nusage: " << usage
               << "\n";
            return false;
        }
    }
    out = v;
    return true;
}

// The handler state is held by shared_ptr, so a handler left registered after the verb returns can never touch a
// destroyed output stream (same pattern as the other plugins' WaitFor).
struct WatchState {
    std::ostream *out = nullptr;
    bool json = false;
    bool active = true;
    size_t pages = 0;
    size_t bans = 0;
    size_t malformed = 0;
};

void PrintPage(WatchState &st, const UserListResult &page) {
    std::ostream &o = *st.out;
    if (st.json) {
        o << "{\"plugin\":\"user-control\",\"event\":\"page\",\"result\":" << unsigned(page.result);
        if (!page.page()) o << ",\"extra\":" << unsigned(page.extra);
        o << ",\"users\":[";
        for (size_t i = 0; i < page.rows.size(); ++i) {
            const UserRow &r = page.rows[i];
            if (i) o << ",";
            o << "{\"account\":" << r.account_id << ",\"character\":" << r.char_id
              << ",\"grade\":" << unsigned(r.grade) << ",\"class\":" << unsigned(r.class_byte)
              << ",\"tariff\":" << r.tariff << ",\"text\":" << JsonString(r.text)
              << ",\"ip\":" << JsonString(IpText(r.ip)) << "}";
        }
        o << "]}\n";
        return;
    }
    if (!page.page()) {
        o << "user-control watch: non-page result " << unsigned(page.result) << " (extra byte "
          << unsigned(page.extra) << ")\n";
        return;
    }
    o << "user-control watch: page result " << unsigned(page.result) << ", " << page.rows.size() << " row(s)\n";
    for (const UserRow &r : page.rows) {
        o << "  account " << r.account_id << " character " << r.char_id << " grade " << unsigned(r.grade)
          << " class " << unsigned(r.class_byte) << " tariff " << r.tariff << " \""
          << SafeText(r.text) << "\" ip \"" << SafeText(IpText(r.ip)) << "\"\n";
    }
}

void PrintBan(WatchState &st, const BanResult &ban) {
    std::ostream &o = *st.out;
    const char *text = BanReasonText(ban.reason);
    if (st.json) {
        o << "{\"plugin\":\"user-control\",\"event\":\"ban\",\"ok\":" << (ban.failed() ? "false" : "true")
          << ",\"result\":" << unsigned(ban.result);
        if (ban.failed()) o << ",\"reason\":" << unsigned(ban.reason);
        o << "}\n";
        return;
    }
    if (ban.failed()) {
        o << "user-control watch: ban result " << unsigned(ban.result) << " (failed";
        if (*text) o << ": " << text;
        o << ")\n";
    } else {
        o << "user-control watch: ban result " << unsigned(ban.result) << " (ok)\n";
    }
}

// `user-control watch <seconds>`: the plugin sends nothing, so the verb only listens for the two registered pushes.
int RunWatch(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> a = Positional(args);
    const char *usage = "user-control watch <seconds>   (listen for 0xB200 pages and 0xB201 ban results)";
    uint64_t seconds = 0;
    if (!PickSeconds(a, 0, usage, seconds, out)) return 2;
    if (a.size() > 1) {
        out << "error: one argument\nusage: " << usage << "\n";
        return 2;
    }
    auto st = std::make_shared<WatchState>();
    st->out = &out;
    st->json = json;
    link.On(kOpUserList, [st](const silkroad::net::Packet &p) {
        if (!st->active) return;
        UserListResult page;
        std::string why;
        if (!ParseUserList(p, page, why)) {
            ++st->malformed;
            *st->out << "user-control watch: malformed 0xB200 push: " << why << "\n";
            return;
        }
        ++st->pages;
        PrintPage(*st, page);
    });
    link.On(kOpBanResult, [st](const silkroad::net::Packet &p) {
        if (!st->active) return;
        BanResult ban;
        std::string why;
        if (!ParseBanResult(p, ban, why)) {
            ++st->malformed;
            *st->out << "user-control watch: malformed 0xB201 push: " << why << "\n";
            return;
        }
        ++st->bans;
        PrintBan(*st, ban);
    });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (link.connected() && std::chrono::steady_clock::now() < deadline) link.Pump(50);
    st->active = false;   // the verb is done: late pushes must not write to `out`
    if (!json) {
        out << "user-control watch: " << st->pages << " page(s), " << st->bans << " ban result(s)";
        if (st->malformed) out << ", " << st->malformed << " malformed";
        out << " in " << seconds << " s\n";
    }
    return 0;
}

}  // namespace

void RegisterUserControlVerbs() {
    Verb watch;
    watch.plugin = "user-control";
    watch.name = "watch";
    watch.writes = false;
    watch.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return RunWatch(link, args, out);
    };
    RegisterVerb(std::move(watch));
}

}  // namespace user_control

}  // namespace smc