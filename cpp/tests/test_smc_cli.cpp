// smc CLI: argument validation, the write-verb guard, the password source. The session is the
// SessionOpener seam: tests count connects and hand the verb a Link over a transport that records bytes.
#include "check.h"
#include "cli.h"
#include "text_safe.h"
#include "silkroad/smc/version.h"

#include <iostream>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <vector>

namespace {

#define CHECK(c) check::is_true((c), "smc_cli: " #c)
void EqImpl(const std::string &a, const std::string &b, const char *w) { check::eq(a, b, w); }
void EqImpl(long a, long b, const char *w) { check::eq(std::to_string(a), std::to_string(b), w); }
#define CHECK_EQ(a, b) EqImpl((a), (b), "smc_cli: " #a)

struct NullTransport : silkroad::net::ByteTransport {
    std::vector<uint8_t> sent;
    bool SendAll(const uint8_t *d, int n) override { sent.insert(sent.end(), d, d + n); return true; }
    bool RecvAll(uint8_t *, int) override { return false; }
    bool WaitReadable(int) override { return true; }
    void Close() override {}
};

struct Probe {
    int connects = 0;
    int verb_runs = 0;
    std::string pass_seen;
    std::string host_seen;
    unsigned port_seen = 0;
    std::vector<std::string> args_seen;
    size_t sent_bytes = 0;
};

void SetEnv(const char *k, const char *v) {
#ifdef _WIN32
    _putenv_s(k, v);
#else
    if (*v) setenv(k, v, 1); else unsetenv(k);
#endif
}

// Install an opener that "logs in" instantly; returns the probe it fills.
Probe &Install() {
    static Probe probe;
    probe = Probe();
    silkroad::smc::SetSessionOpener([](const std::string &host, unsigned port, const std::string &, const std::string &pass,
                             std::ostream &, const std::function<int(silkroad::smc::Link &)> &body) {
        ++probe.connects;
        probe.host_seen = host;
        probe.port_seen = port;
        probe.pass_seen = pass;
        NullTransport t;
        silkroad::smc::Link::Options o;
        o.security_handshake = false;
        silkroad::smc::Link link(t, o);
        const int rc = body(link);
        probe.sent_bytes = t.sent.size();
        return rc;
    });
    return probe;
}

void RegisterTestVerbs(Probe &probe) {
    silkroad::smc::Verb read;
    read.plugin = "testplug"; read.name = "peek"; read.writes = false;
    read.run = [&probe](silkroad::smc::Link &, const std::vector<std::string> &args, std::ostream &out) {
        ++probe.verb_runs;
        probe.args_seen = args;
        out << (silkroad::smc::HasFlag(args, "--json") ? "{\"ok\":true}" : "ok") << "\n";
        return 0;
    };
    silkroad::smc::RegisterVerb(read);
    silkroad::smc::Verb write;
    write.plugin = "testplug"; write.name = "poke"; write.writes = true;
    write.run = [&probe](silkroad::smc::Link &, const std::vector<std::string> &, std::ostream &) { ++probe.verb_runs; return 0; };
    silkroad::smc::RegisterVerb(write);
    silkroad::smc::Verb fail;
    fail.plugin = "testplug"; fail.name = "boom"; fail.writes = false;
    fail.run = [](silkroad::smc::Link &, const std::vector<std::string> &, std::ostream &) { return 1; };
    silkroad::smc::RegisterVerb(fail);
    silkroad::smc::Verb odd;
    odd.plugin = "testplug"; odd.name = "odd"; odd.writes = false;
    odd.run = [](silkroad::smc::Link &, const std::vector<std::string> &, std::ostream &) { return 2; };
    silkroad::smc::RegisterVerb(odd);
}

int Run(const std::vector<std::string> &words, std::string &text) {
    std::vector<std::string> store = words;
    store.insert(store.begin(), "smc");
    std::vector<char *> argv;
    for (auto &s : store) argv.push_back(s.data());
    std::ostringstream out;
    const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
    text = out.str();
    return rc;
}

const std::vector<std::string> kConn = {"--gm", "127.0.0.1:15779", "--user", "op", "--pass-env", "SMC_TEST_PASS"};

std::vector<std::string> Cmd(std::vector<std::string> rest) {
    std::vector<std::string> v = kConn;
    v.insert(v.end(), rest.begin(), rest.end());
    return v;
}

void test_smc_cli_write_verbs_need_yes() {
    Probe &p = Install();
    RegisterTestVerbs(p);
    SetEnv("SMC_TEST_PASS", "pw");
    std::string text;
    CHECK_EQ(Run(Cmd({"testplug", "poke"}), text), 2);
    CHECK_EQ(p.connects, 0);      // refused BEFORE connecting
    CHECK_EQ(p.verb_runs, 0);
    CHECK_EQ(static_cast<int>(p.sent_bytes), 0);
    CHECK_EQ(Run(Cmd({"testplug", "poke", "--yes"}), text), 0);
    CHECK_EQ(p.connects, 1);
    CHECK_EQ(p.verb_runs, 1);
    // a read verb needs no --yes; --json reaches the verb, --yes does not
    CHECK_EQ(Run(Cmd({"testplug", "peek", "7", "--json"}), text), 0);
    CHECK(text.find("{\"ok\":true}") != std::string::npos);
    CHECK(p.args_seen == (std::vector<std::string>{"7", "--json"}));
    CHECK_EQ(Run(Cmd({"testplug", "boom"}), text), 1);   // a verb failure is exit 1
    silkroad::smc::SetSessionOpener(nullptr);
}

void test_smc_cli_unknown_verb() {
    Probe &p = Install();
    RegisterTestVerbs(p);
    SetEnv("SMC_TEST_PASS", "pw");
    std::string text;
    CHECK_EQ(Run(Cmd({"testplug", "nope"}), text), 2);
    CHECK(text.find("peek") != std::string::npos);    // lists the plugin's verbs
    CHECK(text.find("poke") != std::string::npos);
    CHECK_EQ(Run(Cmd({"noplug", "x"}), text), 2);
    CHECK_EQ(Run(Cmd({"testplug"}), text), 2);        // verb missing
    CHECK_EQ(Run({"--user", "op", "--pass-env", "SMC_TEST_PASS", "testplug", "peek"}, text), 2);   // no --gm
    CHECK_EQ(Run({"--gm", "nocolon", "--user", "op", "--pass-env", "SMC_TEST_PASS", "testplug", "peek"}, text), 2);
    CHECK_EQ(p.connects, 0);
    silkroad::smc::SetSessionOpener(nullptr);
}

void test_smc_cli_target() {
    Probe &p = Install();
    RegisterTestVerbs(p);
    SetEnv("SMC_TEST_PASS", "pw");
    std::string text;
    CHECK_EQ(Run(Cmd({"--target", "isro-r", "testplug", "peek"}), text), 2);
    CHECK(text.find("not supported yet") != std::string::npos);
    CHECK_EQ(Run(Cmd({"--target", "other", "testplug", "peek"}), text), 2);
    CHECK_EQ(p.connects, 0);
    CHECK_EQ(Run(Cmd({"--target", "vsro", "testplug", "peek"}), text), 0);
    CHECK_EQ(p.connects, 1);
    silkroad::smc::SetSessionOpener(nullptr);
}

void test_smc_cli_password_from_env_only() {
    Probe &p = Install();
    RegisterTestVerbs(p);
    std::string text;
    // there is no --pass flag: it is an unknown option (exit 2), nothing is sent
    SetEnv("SMC_TEST_PASS", "pw");
    CHECK_EQ(Run({"--gm", "127.0.0.1:15779", "--user", "op", "--pass", "secret", "testplug", "peek"}, text), 2);
    CHECK_EQ(p.connects, 0);
    // unset/empty variable: exit 2, nothing sent
    SetEnv("SMC_TEST_PASS", "");
    CHECK_EQ(Run(Cmd({"testplug", "peek"}), text), 2);
    CHECK_EQ(p.connects, 0);
    // set: the value reaches the login, host/port are split
    SetEnv("SMC_TEST_PASS", "hunter2");
    CHECK_EQ(Run(Cmd({"testplug", "peek"}), text), 0);
    CHECK_EQ(p.pass_seen, "hunter2");
    CHECK_EQ(p.host_seen, "127.0.0.1");
    CHECK_EQ(static_cast<int>(p.port_seen), 15779);
    // the password never appears in output
    CHECK(text.find("hunter2") == std::string::npos);
    silkroad::smc::SetSessionOpener(nullptr);
}

void test_smc_cli_flags_anywhere_and_strict_options() {
    Probe &p = Install();
    RegisterTestVerbs(p);
    SetEnv("SMC_TEST_PASS", "pw");
    std::string text;
    // --json / --yes may come before the plugin
    CHECK_EQ(Run(Cmd({"--json", "testplug", "peek"}), text), 0);
    CHECK(text.find("{\"ok\":true}") != std::string::npos);
    CHECK_EQ(Run(Cmd({"--yes", "testplug", "poke"}), text), 0);
    CHECK_EQ(Run({"--yes", "testplug", "poke", "--gm", "127.0.0.1:15779", "--user", "op", "--pass-env", "SMC_TEST_PASS"}, text), 0);
    // an unknown --option anywhere is refused (exit 2) and nothing is sent
    p.connects = 0;
    CHECK_EQ(Run(Cmd({"testplug", "peek", "--pass", "secret"}), text), 2);
    CHECK_EQ(Run(Cmd({"--pass", "secret", "testplug", "peek"}), text), 2);
    CHECK_EQ(p.connects, 0);
    CHECK_EQ(static_cast<int>(p.sent_bytes), 0);
    CHECK(text.find("secret") == std::string::npos);
    CHECK_EQ(Run(Cmd({"testplug", "peek", "--pass=secret"}), text), 2);   // nor is a value glued to the option shown
    CHECK(text.find("secret") == std::string::npos);
    // after "--" everything is an argument, so a text may start with dashes
    CHECK_EQ(Run(Cmd({"testplug", "peek", "--", "--- restart ---"}), text), 0);
    CHECK_EQ(p.args_seen.size() == 1 ? p.args_seen[0] : std::string("?"), std::string("--- restart ---"));
    // an option that belongs to the verb reaches it, and only it
    silkroad::smc::Verb flagged;
    flagged.plugin = "testplug"; flagged.name = "flagged";
    flagged.run = [&p](silkroad::smc::Link &, const std::vector<std::string> &args, std::ostream &) { p.args_seen = args; return 0; };
    silkroad::smc::RegisterVerb(silkroad::smc::WithFlag("--extra", flagged));
    CHECK_EQ(Run(Cmd({"testplug", "flagged", "--extra"}), text), 0);
    CHECK(silkroad::smc::HasFlag(p.args_seen, "--extra"));
    CHECK_EQ(Run(Cmd({"testplug", "peek", "--extra"}), text), 2);
    // the server puts a search text between quotes in a database command, so a read command refuses a quote
    p.connects = 0;
    CHECK_EQ(Run(Cmd({"testplug", "peek", "a' or 1=1"}), text), 2);
    CHECK_EQ(p.connects, 0);
    CHECK_EQ(Run(Cmd({"testplug", "poke", "don't", "--yes"}), text), 0);
    // a verb's 2 is a usage error and stays 2; any other non-zero result is clamped to 1
    CHECK_EQ(Run(Cmd({"testplug", "odd"}), text), 2);
    CHECK_EQ(Run(Cmd({"testplug", "boom"}), text), 1);
    silkroad::smc::SetSessionOpener(nullptr);
}

void test_smc_json_string_escaping() {
    CHECK_EQ(silkroad::smc::JsonString("a\"b\\c"), "\"a\\\"b\\\\c\"");
    CHECK_EQ(silkroad::smc::JsonString(std::string("\x01\x1f\n\x7f", 4)), "\"\\u0001\\u001f\\u000a\\u007f\"");
    CHECK_EQ(silkroad::smc::JsonString("\xc3\xa9\xe2\x82\xac"), "\"\xc3\xa9\xe2\x82\xac\"");   // valid UTF-8 unchanged
    CHECK_EQ(silkroad::smc::JsonString("a\xff" "b"), "\"a\\u00ffb\"");                         // invalid byte escaped
    CHECK_EQ(silkroad::smc::JsonString("\xc3"), "\"\\u00c3\"");                                // truncated sequence escaped
    CHECK_EQ(silkroad::smc::JsonString("\xc0\x80"), "\"\\u00c0\\u0080\"");                      // overlong lead rejected
}

void test_smc_safe_text() {
    CHECK_EQ(silkroad::smc::SafeText("a\x1b[2J\x7f"), "a\\x1b[2J\\x7f");
    CHECK_EQ(silkroad::smc::SafeText("\xc2\x9b" "2J"), "\\xc2\\x9b2J");      // U+009B is a control sequence start too
    CHECK_EQ(silkroad::smc::SafeText("\xc3\xa9 \xc2\xa9"), "\xc3\xa9 \xc2\xa9");
}

void test_smc_fail_shapes() {
    std::ostringstream plain, js;
    CHECK_EQ(silkroad::smc::Fail(plain, false, "cas", "chat", "the session is closed", 1), 1);
    CHECK_EQ(plain.str(), "error: the session is closed\n");
    CHECK_EQ(silkroad::smc::Fail(js, true, "cas", "chat", "bad \"x\"", 2), 2);
    CHECK_EQ(js.str(), "{\"plugin\":\"cas\",\"verb\":\"chat\",\"ok\":false,\"error\":\"bad \\\"x\\\"\"}\n");
}

void test_smc_json_usage_error_is_json() {
    Probe &p = Install();
    RegisterTestVerbs(p);
    SetEnv("SMC_TEST_PASS", "pw");
    std::string text;
    // a verb that prints plain usage text and returns 2 is re-emitted as the Fail object under --json
    silkroad::smc::Verb bad;
    bad.plugin = "testplug"; bad.name = "badargs"; bad.writes = false;
    bad.run = [](silkroad::smc::Link &, const std::vector<std::string> &, std::ostream &out) {
        out << "error: nope\nusage: testplug badargs <x>\n";
        return 2;
    };
    silkroad::smc::RegisterVerb(bad);
    CHECK_EQ(Run(Cmd({"testplug", "badargs", "--json"}), text), 2);
    CHECK(text.find("{\"plugin\":\"testplug\",\"verb\":\"badargs\",\"ok\":false,\"error\":\"nope\\u000ausage:") == 0);
    CHECK_EQ(Run(Cmd({"testplug", "badargs"}), text), 2);
    CHECK(text.find("error: nope") == 0);
    // the same for a failure the verb printed as plain text; plain notes of a verb that worked stay off stdout
    silkroad::smc::Verb failed;
    failed.plugin = "testplug"; failed.name = "failed";
    failed.run = [](silkroad::smc::Link &, const std::vector<std::string> &args, std::ostream &out) {
        out << "error: no luck\n";
        return args.empty() || args[0] != "fine" ? 1 : 0;
    };
    silkroad::smc::RegisterVerb(failed);
    CHECK_EQ(Run(Cmd({"testplug", "failed", "--json"}), text), 1);
    CHECK_EQ(text, "{\"plugin\":\"testplug\",\"verb\":\"failed\",\"ok\":false,\"error\":\"no luck\"}\n");
    std::ostringstream notes;
    std::streambuf *const stderr_buf = std::cerr.rdbuf(notes.rdbuf());
    const int fine = Run(Cmd({"testplug", "failed", "fine", "--json"}), text);
    std::cerr.rdbuf(stderr_buf);
    CHECK_EQ(fine, 0);
    CHECK_EQ(text, "");
    CHECK_EQ(notes.str(), "error: no luck\n");
    CHECK_EQ(Run(Cmd({"noplug", "x", "--json"}), text), 2);
    CHECK(text.find("\"ok\":false") != std::string::npos);
    silkroad::smc::SetSessionOpener(nullptr);
}

void test_smc_help_and_version() {
    Probe &p = Install();
    RegisterTestVerbs(p);
    SetEnv("SMC_TEST_PASS", "");   // help and version need no login and no password
    std::string text;
    CHECK_EQ(Run({"--version"}, text), 0);
    CHECK_EQ(text, std::string("smc ") + silkroad::smc::Version() + "\n");
    CHECK_EQ(Run({"help"}, text), 0);
    CHECK(text.find("testplug: ") != std::string::npos);
    CHECK(text.find(" peek ") != std::string::npos);
    CHECK(text.find("poke(write)") != std::string::npos);   // a write verb is marked, a read verb is not
    CHECK(text.find("peek(write)") == std::string::npos);
    CHECK(text.find("session: ") != std::string::npos);     // the built-in verbs are listed too
    CHECK_EQ(Run({"--help"}, text), 0);
    CHECK_EQ(Run({"testplug", "help"}, text), 0);
    CHECK(text.find("  peek\n") != std::string::npos);
    CHECK(text.find("  poke  (write: needs --yes)\n") != std::string::npos);
    CHECK_EQ(Run({"noplug", "help"}, text), 2);             // an unknown plugin is still a usage error
    CHECK_EQ(Run({}, text), 2);
    CHECK(text.find("smc --gm") != std::string::npos);      // the banner names the program `smc`
    CHECK_EQ(p.connects, 0);
    silkroad::smc::SetSessionOpener(nullptr);
}

} // namespace

int run_smc_cli_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_smc_cli_write_verbs_need_yes(); done("test_smc_cli_write_verbs_need_yes");
    test_smc_cli_unknown_verb(); done("test_smc_cli_unknown_verb");
    test_smc_cli_target(); done("test_smc_cli_target");
    test_smc_cli_password_from_env_only(); done("test_smc_cli_password_from_env_only");
    test_smc_cli_flags_anywhere_and_strict_options(); done("test_smc_cli_flags_anywhere_and_strict_options");
    test_smc_json_string_escaping(); done("test_smc_json_string_escaping");
    test_smc_safe_text(); done("test_smc_safe_text");
    test_smc_fail_shapes(); done("test_smc_fail_shapes");
    test_smc_json_usage_error_is_json(); done("test_smc_json_usage_error_is_json");
    test_smc_help_and_version(); done("test_smc_help_and_version");
    return 0;
}
