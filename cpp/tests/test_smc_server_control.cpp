// ServerControl plugin codec: golden bytes for every builder and layout / truncation cases for
// every parser. Golden bodies are written out by hand from the retail export ServerControl.dll lines cited at each
// test, never from the builder's output.
#include "check.h"
#include "cli.h"
#include "plugins/server_control_monitor.h"
#include "plugins/server_control_verbs.h"
#include "silkroad/smc/plugins/server_control.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <functional>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

#define CHECK(c) check::is_true((c), "smc_server_control: " #c)

namespace sc = silkroad::smc::server_control;

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

bool Bytes(const silkroad::net::Packet &p, uint16_t op, const std::vector<uint8_t> &want) {
    return p.opcode == op && p.body == want;
}

// Every strict prefix of `body` must fail to parse with `parse`.
template <typename Out, typename Fn>
bool AllPrefixesFail(uint16_t op, const std::vector<uint8_t> &body, size_t from, Fn parse) {
    for (size_t n = from; n < body.size(); ++n) {
        Out out;
        std::string why;
        if (parse(Pkt(op, std::vector<uint8_t>(body.begin(), body.begin() + n)), out, why)) return false;
    }
    return true;
}

// ---- the sweeps and the command locks, as a console that stays up uses them -----------------------------------------
sc::SmcNode MakeNode(uint16_t id, int state, sc::SmcModuleKind kind = sc::SmcModuleKind::Other, uint16_t certifier = 1,
                     uint16_t machine = 2) {
    sc::SmcNode n;
    n.id = id;
    n.state = state;
    n.kind = kind;
    n.certifier_id = certifier;
    n.machine_id = machine;
    return n;
}

// Node 1 Certification (up), node 2 MachineManager (up), node 5 GlobalManager, node 9 offline, node 10 operating.
std::vector<sc::SmcNode> SweepNodes() {
    return {MakeNode(1, 5, sc::SmcModuleKind::Certification, 0, 0), MakeNode(2, 5, sc::SmcModuleKind::MachineManager, 1, 0),
            MakeNode(5, 5, sc::SmcModuleKind::GlobalManager, 1, 2), MakeNode(9, 8), MakeNode(10, 5), MakeNode(11, 4),
            MakeNode(12, 0)};
}

// ---- the verbs, against a scripted GlobalManager --------------------------------------------------------------------

struct ScriptedTransport : silkroad::net::ByteTransport {
    std::deque<uint8_t> rx;
    std::vector<uint8_t> sent;
    bool fail_send = false;   // the peer is gone: every send fails
    bool SendAll(const uint8_t *data, int len) override {
        if (fail_send) return false;
        sent.insert(sent.end(), data, data + len);
        return true;
    }
    bool RecvAll(uint8_t *data, int len) override {
        if (rx.size() < static_cast<size_t>(len)) return false;
        for (int i = 0; i < len; ++i) {
            data[i] = rx.front();
            rx.pop_front();
        }
        return true;
    }
    bool WaitReadable(int) override { return !rx.empty(); }
    void Close() override {}
    void Feed(const silkroad::net::Packet &packet) {
        const std::vector<uint8_t> frame = packet.Frame(nullptr, false);
        rx.insert(rx.end(), frame.begin(), frame.end());
    }
    void Reset() {
        rx.clear();
        sent.clear();
        fail_send = false;
    }
};

ScriptedTransport g_transport;

void SetEnv(const char *key, const char *value) {
#ifdef _WIN32
    _putenv_s(key, value);
#else
    setenv(key, value, 1);
#endif
}

int RunVerb(const std::vector<std::string> &rest, std::string &text) {
    silkroad::smc::SetSessionOpener([](const std::string &, unsigned, const std::string &, const std::string &,
                                       std::ostream &, const std::function<int(silkroad::smc::Link &)> &body) {
        silkroad::smc::Link::Options options;
        options.security_handshake = false;
        silkroad::smc::Link link(g_transport, options);
        return body(link);
    });
    SetEnv("SMC_SC_TEST_PASS", "pw");
    std::vector<std::string> store = {"smc", "--gm", "127.0.0.1:1", "--user", "op", "--pass-env", "SMC_SC_TEST_PASS"};
    store.insert(store.end(), rest.begin(), rest.end());
    std::vector<char *> argv;
    for (std::string &word : store) argv.push_back(word.data());
    std::ostringstream out;
    const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
    silkroad::smc::SetSessionOpener(nullptr);
    text = out.str();
    return rc;
}

// The opcodes of the frames the verb wrote, in order.
std::vector<uint16_t> SentOpcodes() {
    std::vector<uint16_t> ops;
    const std::vector<uint8_t> &b = g_transport.sent;
    size_t pos = 0;
    while (pos + 6 <= b.size()) {
        const size_t length = static_cast<size_t>(b[pos] | (b[pos + 1] << 8)) & 0x7fffu;
        ops.push_back(static_cast<uint16_t>(b[pos + 2] | (b[pos + 3] << 8)));
        pos += 6 + length;
    }
    return ops;
}

bool Sent(uint16_t opcode) {
    for (uint16_t op : SentOpcodes()) {
        if (op == opcode) return true;
    }
    return false;
}

void Put16(std::vector<uint8_t> &b, size_t at, uint16_t v) {
    b[at] = static_cast<uint8_t>(v);
    b[at + 1] = static_cast<uint8_t>(v >> 8);
}

// A 0xB002 with five programs and five processes on one machine. Program ids: 1 Certification, 2 MachineManager,
// 3 SR_ShardManager, 4 GatewayServer, 5 GlobalManager. Process id = program id; 3 is offline, the others are up.
// The machine's MachineManager is process 2. The gateway's state and the shard of process 3 and its state can be chosen.
silkroad::net::Packet ArchitectureAnswer(uint8_t gateway_state = 5, uint16_t shard = 0, uint8_t shard_state = 0) {
    static const char *const kNames[] = {"Certification", "MachineManager", "SR_ShardManager", "GatewayServer", "GlobalManager"};
    silkroad::net::Packet p;
    p.opcode = 0xb002;
    std::vector<uint8_t> &b = p.body;
    for (int i = 0; i < 5; ++i) {   // list 1: programs
        std::vector<uint8_t> rec(0x41, 0);
        rec[0] = static_cast<uint8_t>(i + 1);
        const std::string name = kNames[i];
        std::copy(name.begin(), name.end(), rec.begin() + 1);
        b.push_back(1);
        b.insert(b.end(), rec.begin(), rec.end());
    }
    b.push_back(0);
    b.push_back(0);   // list 2
    b.push_back(0);   // list 3
    b.push_back(0);   // list 4
    b.push_back(0);   // list 5
    b.push_back(0);   // list 6: shards
    {                 // list 7: one machine, address 0x11223344, MachineManager node 2
        std::vector<uint8_t> rec(0x47, 0);
        rec[0] = 0x44; rec[1] = 0x33; rec[2] = 0x22; rec[3] = 0x11;
        Put16(rec, 0x45, 2);
        b.push_back(1);
        b.insert(b.end(), rec.begin(), rec.end());
        b.push_back(0);
    }
    for (int i = 1; i <= 5; ++i) {   // list 8: processes
        std::vector<uint8_t> rec(0x28, 0);
        Put16(rec, 0, static_cast<uint16_t>(i));
        rec[6] = 0x44; rec[7] = 0x33; rec[8] = 0x22; rec[9] = 0x11;
        rec[0xa] = static_cast<uint8_t>(i);
        Put16(rec, 0xc, i == 1 ? 0 : 1);    // certifier: process 1
        rec[0x10] = static_cast<uint8_t>(i == 3 ? shard_state : i == 4 ? gateway_state : 5);   // by default 3 is offline, the others operating
        if (i == 3) Put16(rec, 4, shard);
        b.push_back(1);
        b.insert(b.end(), rec.begin(), rec.end());
    }
    b.push_back(0);
    b.push_back(0);   // list 9
    return p;
}

silkroad::net::Packet Answer(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

// The console's refusals: the request must not leave, the exit code must be 1, and the text must say why.
void ExpectRefused(const std::vector<std::string> &words, const char *why_text, uint16_t request_opcode, const char *name) {
    g_transport.Reset();
    g_transport.Feed(ArchitectureAnswer());
    std::string text;
    const int rc = RunVerb(words, text);
    check::is_true(rc == 1, (std::string(name) + " exit 1").c_str());
    check::is_true(!Sent(request_opcode), (std::string(name) + " sends nothing").c_str());
    check::is_true(Sent(0x7002), (std::string(name) + " asked for the server list").c_str());
    check::is_true(text.find(why_text) != std::string::npos, (std::string(name) + " says why: " + text).c_str());
}

void run_server_control_verb_tests(const std::function<void(const char *)> &done) {
    silkroad::smc::server_control::RegisterServerControlVerbs();
    std::string text;

    // launch: only an offline server may be launched (ServerControl.dll FUN_10007dd0).
    ExpectRefused({"server-control", "launch", "4", "--yes"}, "server is not offline", 0x7006, "launch_running");
    ExpectRefused({"server-control", "launch", "99", "--yes"}, "not in the server list", 0x7006, "launch_unknown");
    g_transport.Reset();
    g_transport.Feed(ArchitectureAnswer());
    g_transport.Feed(Answer(0xb006, {0x01, 0x03, 0x00}));
    check::is_true(RunVerb({"server-control", "launch", "3", "--yes"}, text) == 0, "launch_offline exit 0");
    check::is_true(Sent(0x7006), "launch_offline sends 0x7006");
    done("test_smc_server_control_launch_is_refused_like_the_console");

    // shutdown and kill: not an offline server, never the GlobalManager, the Certification or a MachineManager (FUN_10007f70).
    ExpectRefused({"server-control", "shutdown", "5", "--yes"}, "illegal server module", 0x7007, "shutdown_global_manager");
    ExpectRefused({"server-control", "shutdown", "1", "--yes"}, "illegal server module", 0x7007, "shutdown_certification");
    ExpectRefused({"server-control", "shutdown", "2", "--yes"}, "illegal server module", 0x7007, "shutdown_machine_manager");
    ExpectRefused({"server-control", "shutdown", "3", "--yes"}, "already offline", 0x7007, "shutdown_offline");
    ExpectRefused({"server-control", "kill", "5", "--yes"}, "illegal server module", 0x7308, "kill_global_manager");
    g_transport.Reset();
    g_transport.Feed(ArchitectureAnswer());
    g_transport.Feed(Answer(0xb007, {0x01, 0x04, 0x00}));
    check::is_true(RunVerb({"server-control", "shutdown", "4", "--yes"}, text) == 0, "shutdown_gateway exit 0");
    check::is_true(Sent(0x7007), "shutdown_gateway sends 0x7007");
    done("test_smc_server_control_shutdown_and_kill_are_refused_like_the_console");

    // start-service / stop-service: a node the console passes by gets no frame.
    ExpectRefused({"server-control", "start-service", "3", "--yes"}, "nothing was sent", 0x7008, "start_service_offline");
    ExpectRefused({"server-control", "start-service", "4", "--yes"}, "nothing was sent", 0x7008, "start_service_gateway_state_5");
    g_transport.Reset();
    g_transport.Feed(ArchitectureAnswer(4));
    g_transport.Feed(Answer(0xb008, {0x01, 0x00, 0x01, 0x04, 0x00}));
    check::is_true(RunVerb({"server-control", "start-service", "4", "--yes"}, text) == 0, "start_service_gateway exit 0");
    check::is_true(Sent(0x7008), "start_service_gateway sends 0x7008");
    done("test_smc_server_control_service_commands_follow_the_state_rule");

    // set-service-type takes the words and the numbers; 1 is examine and 2 is hidden.
    for (const char *word : {"hidden", "HIDDEN", "2"}) {
        g_transport.Reset();
        g_transport.Feed(Answer(0xb011, {0x01, 0x07, 0x00, 0x02}));
        check::is_true(RunVerb({"server-control", "set-service-type", "7", word, "--yes"}, text) == 0, "service_type_hidden exit 0");
        const std::vector<uint8_t> &s = g_transport.sent;
        check::is_true(s.size() >= 9 && s[s.size() - 3] == 0x07 && s[s.size() - 2] == 0x00 && s[s.size() - 1] == 0x02,
                       "service_type_hidden sends type 2");
    }
    g_transport.Reset();
    g_transport.Feed(Answer(0xb011, {0x01, 0x07, 0x00, 0x01}));
    check::is_true(RunVerb({"server-control", "set-service-type", "7", "examine", "--yes"}, text) == 0, "service_type_examine exit 0");
    check::is_true(!g_transport.sent.empty() && g_transport.sent.back() == 0x01, "service_type_examine sends type 1");
    g_transport.Reset();
    check::is_true(RunVerb({"server-control", "set-service-type", "7", "3", "--yes"}, text) == 2, "service_type_3 is a usage error");
    check::is_true(g_transport.sent.empty(), "service_type_3 sends nothing");
    done("test_smc_server_control_set_service_type_words");

    // suspect-show: the third u32 of the answer is the command (2), so a done answer with a list is not a failure.
    g_transport.Reset();
    g_transport.Feed(Answer(0xb203, {0x01, 0x14, 0x80, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                                    0x00, 0x0a, 0x00, 0x00, 0x00}));
    check::is_true(RunVerb({"server-control", "suspect-show", "3"}, text) == 0, "suspect_show exit 0");
    check::is_true(text.find("jid 10") != std::string::npos, "suspect_show lists the jid");
    g_transport.Reset();
    g_transport.Feed(Answer(0xb203, {0x01, 0x14, 0x80, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}));
    check::is_true(RunVerb({"server-control", "suspect-show", "3"}, text) == 1, "suspect_failed exit 1");
    done("test_smc_server_control_suspect_answer_result_is_the_first_u32");

    // refresh-article: [u16 node][u8 result]. The old reading used the low byte of the node id as the result.
    g_transport.Reset();
    g_transport.Feed(Answer(0xb202, {0x01, 0x00, 0x02}));
    check::is_true(RunVerb({"server-control", "refresh-article", "--yes"}, text) == 1, "refresh_article_failed exit 1");
    g_transport.Reset();
    g_transport.Feed(Answer(0xb202, {0x04, 0x00, 0x01}));
    check::is_true(RunVerb({"server-control", "refresh-article", "--yes"}, text) == 0, "refresh_article_ok exit 0");
    done("test_smc_server_control_refresh_article_reads_the_result_byte");
}


// ---- the long-running monitor, with a fake clock and a scripted link ------------------------------------------------------

// Every frame the link wrote so far, with its body.
std::vector<silkroad::net::Packet> SentPackets() {
    std::vector<silkroad::net::Packet> out;
    const std::vector<uint8_t> &b = g_transport.sent;
    size_t pos = 0;
    while (pos + 6 <= b.size()) {
        const size_t length = static_cast<size_t>(b[pos] | (b[pos + 1] << 8)) & 0x7fffu;
        silkroad::net::Packet p;
        p.opcode = static_cast<uint16_t>(b[pos + 2] | (b[pos + 3] << 8));
        p.body.assign(b.begin() + static_cast<std::ptrdiff_t>(pos + 6), b.begin() + static_cast<std::ptrdiff_t>(pos + 6 + length));
        out.push_back(std::move(p));
        pos += 6 + length;
    }
    return out;
}

size_t CountSent(uint16_t opcode) {
    size_t n = 0;
    for (const silkroad::net::Packet &p : SentPackets()) {
        if (p.opcode == opcode) ++n;
    }
    return n;
}

std::vector<std::vector<uint8_t>> BodiesSent(uint16_t opcode) {
    std::vector<std::vector<uint8_t>> out;
    for (const silkroad::net::Packet &p : SentPackets()) {
        if (p.opcode == opcode) out.push_back(p.body);
    }
    return out;
}

using Bodies = std::vector<std::vector<uint8_t>>;

bool Has(const std::string &text, const char *part) { return text.find(part) != std::string::npos; }

// A 0x2005 push of module state changes: [kinds 1][skip] then { [marker 1][u16 id][u32 state] }* [marker 2].
silkroad::net::Packet TopologyPush(const std::vector<std::pair<uint16_t, uint32_t>> &states) {
    std::vector<uint8_t> b = {0x01, 0x00};
    for (const auto &st : states) {
        b.push_back(0x01);
        b.push_back(static_cast<uint8_t>(st.first));
        b.push_back(static_cast<uint8_t>(st.first >> 8));
        for (int shift = 0; shift < 32; shift += 8) b.push_back(static_cast<uint8_t>(st.second >> shift));
    }
    b.push_back(0x02);
    return Pkt(0x2005, b);
}

const std::vector<uint8_t> kGmIdent = {0x0d, 0x00, 'G', 'l', 'o', 'b', 'a', 'l', 'M', 'a', 'n', 'a', 'g', 'e', 'r', 0x00};

// A logged-in link on the scripted transport and a Monitor on the same fake clock. The server list (node 1 Certification, 2
// MachineManager, 3 SR_ShardManager offline, 4 GatewayServer and 5 GlobalManager operating) is waiting at the link when it starts.
struct MonitorRig {
    uint64_t now = 1000;
    std::ostringstream out;
    std::unique_ptr<silkroad::smc::Link> link;
    std::unique_ptr<sc::Monitor> monitor;

    explicit MonitorRig(bool with_list, uint8_t gateway_state = 5, uint16_t shard = 0, uint8_t shard_state = 0) {
        g_transport.Reset();
        g_transport.Feed(Pkt(0x2001, kGmIdent));
        g_transport.Feed(Pkt(0xb001, {0x01}));
        if (with_list) g_transport.Feed(ArchitectureAnswer(gateway_state, shard, shard_state));
        silkroad::smc::Link::Options options;
        options.security_handshake = false;
        link = std::make_unique<silkroad::smc::Link>(g_transport, options);
        link->SetClock([this] { return now; });
        link->Login("op", "pw", 2000);
        while (link->Pump(0)) {
        }   // frames nobody handles yet are kept for the monitor
        monitor = std::make_unique<sc::Monitor>(*link, out, [this] { return now; });
        monitor->Start();
    }
    ~MonitorRig() {
        monitor.reset();
        link.reset();
    }
    void At(uint64_t t) {
        now = t;
        monitor->Step(0);
    }
    void Type(uint64_t t, const char *line) {
        now = t;
        monitor->Command(line);
    }
    void Feed(const silkroad::net::Packet &p) { g_transport.Feed(p); }
    std::string Text() const { return out.str(); }
};

void run_monitor_tests(const std::function<void(const char *)> &done) {
    silkroad::smc::server_control::RegisterServerControlVerbs();

    // plugin_init: the one 0x7012 goes out at start, and the list the login asked for is taken from the link.
    {
        MonitorRig rig(true);
        CHECK(CountSent(0x7012) == 1);
        CHECK(rig.monitor->nodes().size() == 5);
        CHECK(Has(rig.Text(), "server list: 5 process(es)"));
        CHECK(!rig.monitor->done());
        rig.At(1100);
        CHECK(CountSent(0x7012) == 1);
        // its answer prints the shard list
        rig.Feed(Answer(0xb012, {0x01, 0x01, 0x03, 0x00, 0x01, 0x00}));
        rig.At(1200);
        CHECK(Has(rig.Text(), "shard 3 service type 1"));
    }
    done("test_smc_server_control_monitor_sends_the_plugin_init_frame_at_connect");

    // keepalive: the 0x7204 status poll every 1666 ms, never counted as activity; the 0x2002 once 5000 ms passed without activity.
    {
        MonitorRig rig(false);
        rig.At(2665);
        CHECK(CountSent(0x7204) == 0);
        rig.At(2666);
        CHECK(CountSent(0x7204) == 1);
        rig.At(2667);
        CHECK(CountSent(0x7204) == 1);
        rig.At(4332);
        CHECK(CountSent(0x7204) == 2);
        const size_t keepalives = CountSent(0x2002);
        rig.At(5999);   // 4999 ms after the last plugin frame (the 0x7012 at 1000): the polls in between did not count
        CHECK(CountSent(0x2002) == keepalives);
        rig.At(6000);
        CHECK(CountSent(0x2002) == keepalives + 1);
        rig.At(6001);
        CHECK(CountSent(0x2002) == keepalives + 1);
        rig.At(10999);
        CHECK(CountSent(0x2002) == keepalives + 1);
        rig.At(11000);
        CHECK(CountSent(0x2002) == keepalives + 2);
        // no list yet: nothing to sweep
        CHECK(CountSent(0x7005) == 0 && CountSent(0x7009) == 0);
        // the 0xB204 answer prints a line, and only when it changed
        const silkroad::net::Packet users = Answer(0xb204, {0x16, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00});
        rig.Feed(users);
        rig.At(11001);
        rig.Feed(users);
        rig.At(11002);
        const std::string text = rig.Text();
        const size_t first = text.find("users: total 5");
        CHECK(first != std::string::npos && text.find("users: total 5", first + 1) == std::string::npos);
    }
    done("test_smc_server_control_monitor_keeps_the_link_alive_on_both_halves");

    // faculty_poll_loop and perf_poll_loop: every 5000 ms, only nodes in state 4 or 5, never the management modules.
    {
        MonitorRig rig(true);
        rig.At(5999);
        CHECK(CountSent(0x7005) == 0 && CountSent(0x7009) == 0);
        rig.At(6000);
        CHECK((BodiesSent(0x7005) == Bodies{{0x04, 0x00}}));   // node 3 is offline, 1 / 2 / 5 are skipped by kind
        CHECK((BodiesSent(0x7009) == Bodies{{0x02, 0x00}}));   // the one MachineManager
        rig.At(10999);
        CHECK(CountSent(0x7005) == 1 && CountSent(0x7009) == 1);
        rig.At(11000);
        CHECK(CountSent(0x7005) == 2 && CountSent(0x7009) == 2);
        CHECK(rig.monitor->nodes()[3].pending_probes == 2);
        // node 3 comes up (state 4): it joins the next sweep, in list order
        rig.Feed(TopologyPush({{3, 4}}));
        rig.At(11500);
        CHECK(Has(rig.Text(), "node 3 SR_ShardManager: offline -> standby"));
        // an answer from node 4 ends its unanswered count
        rig.Feed(Answer(0xb005, {0x01, 0x04, 0x00, 0x10, 0x00, 0x00, 0x00}));
        rig.At(12000);
        CHECK(rig.monitor->nodes()[3].pending_probes == 0);
        CHECK(Has(rig.Text(), "faculty node 4 GatewayServer: ok, 16 ms"));
        rig.At(16000);
        const std::vector<std::vector<uint8_t>> polls = BodiesSent(0x7005);
        CHECK(polls.size() == 4 && polls[2] == std::vector<uint8_t>({0x03, 0x00}) && polls[3] == std::vector<uint8_t>({0x04, 0x00}));
        CHECK(CountSent(0x7009) == 3);
        CHECK(rig.monitor->nodes()[3].pending_probes == 1 && rig.monitor->nodes()[2].pending_probes == 1);
        // node 4 goes down: probed no more, its counter back at 0
        rig.Feed(TopologyPush({{4, 8}}));
        rig.At(16500);
        rig.At(21000);
        CHECK(BodiesSent(0x7005).size() == 5 && BodiesSent(0x7005).back() == std::vector<uint8_t>({0x03, 0x00}));
        CHECK(rig.monitor->nodes()[3].pending_probes == 0);
        // the perf answer prints a line, a failure too
        rig.Feed(Answer(0xb009, {0x02, 0x03, 0x02, 0x00}));
        rig.At(21001);
        CHECK(Has(rig.Text(), "perf machine node 2 MachineManager: failed (reason 3)"));
    }
    done("test_smc_server_control_monitor_polls_each_interval_only_nodes_in_state_4_or_5");

    // launch_button: the 10000 ms lock refuses a second launch, expires on the clock, and the answer releases it.
    {
        MonitorRig rig(true);
        rig.Type(2000, "launch 3");
        CHECK((BodiesSent(0x7006) == Bodies{{0x03, 0x00}}));
        CHECK(rig.monitor->IsLocked(3) && Has(rig.Text(), "launch node 3 SR_ShardManager: sent, control locked for 10000 ms"));
        rig.Type(11999, "launch 3");
        CHECK(CountSent(0x7006) == 1 && Has(rig.Text(), "control locked; nothing was sent"));
        rig.At(12000);
        CHECK(!rig.monitor->IsLocked(3) && Has(rig.Text(), "node 3 SR_ShardManager: no answer within the window, control lock released"));
        rig.Type(12000, "launch 3");
        CHECK(CountSent(0x7006) == 2);
        // a good answer releases the lock at once, and the next launch goes out
        rig.Feed(Answer(0xb006, {0x01, 0x03, 0x00}));
        rig.At(12100);
        CHECK(!rig.monitor->IsLocked(3) && Has(rig.Text(), "launch node 3 SR_ShardManager: done"));
        rig.Type(12100, "launch 3");
        CHECK(CountSent(0x7006) == 3);
        // a failed answer releases it too
        rig.Feed(Answer(0xb006, {0x02, 0x03, 0x03, 0x00}));
        rig.At(12200);
        CHECK(!rig.monitor->IsLocked(3) && Has(rig.Text(), "launch node 3 SR_ShardManager: failed, relaymsg failed"));
        CHECK(!rig.monitor->HasOpenLocks());
    }
    done("test_smc_server_control_monitor_launch_lock_is_10_seconds");

    // shutdown_button: 10000 ms for shutdown, 60000 ms for kill, one lock per node for every command.
    {
        MonitorRig rig(true, 4);
        rig.Type(2000, "shutdown 4");
        CHECK((BodiesSent(0x7007) == Bodies{{0x04, 0x00}}));
        rig.Type(2500, "kill 4");
        CHECK(CountSent(0x7308) == 0 && Has(rig.Text(), "control locked"));
        rig.Type(2600, "start-service 4");   // the same map: a service command is held by a shutdown lock
        CHECK(CountSent(0x7008) == 0 && Has(rig.Text(), "refused: start service failed : 4:GatewayServer - control locked; nothing was sent"));
        rig.Type(2700, "stop-service 4");
        CHECK(CountSent(0x7008) == 0 && Has(rig.Text(), "refused: stop service failed : 4:GatewayServer - control locked; nothing was sent"));
        rig.Type(11999, "kill 4");
        CHECK(CountSent(0x7308) == 0);
        rig.At(12000);
        rig.Type(12000, "kill 4");
        CHECK((BodiesSent(0x7308) == Bodies{{0x04, 0x00}}));
        CHECK(Has(rig.Text(), "kill node 4 GatewayServer: sent, control locked for 60000 ms"));
        rig.Type(12001, "shutdown 4");
        rig.Type(71999, "shutdown 4");
        CHECK(CountSent(0x7007) == 1);
        rig.Type(72000, "shutdown 4");
        CHECK(CountSent(0x7007) == 2);
        // the shutdown answer releases its node
        rig.Feed(Answer(0xb007, {0x01, 0x04, 0x00}));
        rig.At(72100);
        CHECK(!rig.monitor->IsLocked(4));
    }
    done("test_smc_server_control_monitor_shutdown_locks_are_10_and_60_seconds");
    {
        MonitorRig rig(true);   // the console's own refusals, nothing sent
        rig.Type(2000, "shutdown 5");
        CHECK(Has(rig.Text(), "illegal server module : 5:GlobalManager"));
        rig.Type(2000, "shutdown 2");
        rig.Type(2000, "shutdown 1");
        rig.Type(2000, "shutdown 3");
        CHECK(Has(rig.Text(), "server is already offline : 3:SR_ShardManager"));
        rig.Type(2000, "launch 4");
        CHECK(Has(rig.Text(), "server is not offline : 4:GatewayServer"));
        rig.Type(2000, "launch 99");
        CHECK(Has(rig.Text(), "node 99 is not in the server list"));
        rig.Type(2000, "kill 5");
        CHECK(CountSent(0x7006) == 0 && CountSent(0x7007) == 0 && CountSent(0x7308) == 0);
        CHECK(!rig.monitor->HasOpenLocks());
    }
    done("test_smc_server_control_monitor_refuses_like_the_console");

    // start_stop_button: 1000 ms per node; another node is not held.
    {
        MonitorRig rig(true, 4, 1, 0);   // node 3 belongs to shard 1 and is offline
        rig.Type(3000, "start-service 4");
        CHECK((BodiesSent(0x7008) == Bodies{{0x01, 0x04, 0x00}}));
        rig.Type(3999, "stop-service 4");
        CHECK(CountSent(0x7008) == 1 && Has(rig.Text(), "refused: stop service failed : 4:GatewayServer - control locked; nothing was sent"));
        rig.Type(3999, "start-service 4");
        CHECK(CountSent(0x7008) == 1 && Has(rig.Text(), "refused: start service failed : 4:GatewayServer - control locked; nothing was sent"));
        rig.Type(4000, "stop-service 4");
        CHECK(CountSent(0x7008) == 2 && BodiesSent(0x7008)[1] == std::vector<uint8_t>({0x02, 0x04, 0x00}));
        rig.Type(4000, "start-service 3");   // not in state 4: passed by
        CHECK(CountSent(0x7008) == 2 && !rig.monitor->IsLocked(3) && Has(rig.Text(), "start-service node 3 SR_ShardManager: nothing was sent"));
        rig.Feed(TopologyPush({{3, 4}}));
        rig.At(4001);
        rig.Type(4001, "start-service 3");   // now in state 4, and node 4's lock does not hold it
        CHECK(CountSent(0x7008) == 3);
        // the answer releases the node before the window ends
        rig.Feed(Answer(0xb008, {0x01, 0x00, 0x02, 0x04, 0x00}));
        rig.At(4002);
        CHECK(!rig.monitor->IsLocked(4) && rig.monitor->IsLocked(3));
        CHECK(Has(rig.Text(), "service node 4 GatewayServer: operate [STOP_SERVICE] success"));
        rig.Feed(Answer(0xb008, {0x02, 0x01, 0x01, 0x03, 0x00}));
        rig.At(4003);
        CHECK(!rig.monitor->IsLocked(3) && Has(rig.Text(), "operate [START_SERVICE] failed, relaymsg failed"));
    }
    done("test_smc_server_control_monitor_service_lock_is_1000_ms_per_node");

    // state changes and unknown modules
    {
        MonitorRig rig(true);
        rig.Feed(TopologyPush({{4, 0}}));
        rig.At(1500);
        CHECK(Has(rig.Text(), "node 4 GatewayServer: operating -> offline"));
        const size_t asked = CountSent(0x7002);
        rig.Feed(TopologyPush({{77, 5}}));
        rig.At(1600);
        CHECK(CountSent(0x7002) == asked + 1);
        rig.Feed(TopologyPush({{77, 5}}));
        rig.At(1700);
        CHECK(CountSent(0x7002) == asked + 1);   // one request in flight
        rig.Feed(ArchitectureAnswer());
        rig.At(1800);
        CHECK(Has(rig.Text(), "node 4 GatewayServer: offline -> operating"));   // the fresh list says it is up again
        CHECK(rig.monitor->nodes().size() == 5);
        CHECK(!Has(rig.Text(), "malformed"));
    }
    done("test_smc_server_control_monitor_follows_state_changes");

    // the typed commands
    {
        MonitorRig rig(true);
        CHECK(rig.monitor->Command(""));
        CHECK(rig.monitor->Command("frobnicate"));
        CHECK(Has(rig.Text(), "unknown command 'frobnicate'"));
        CHECK(rig.monitor->Command("launch"));
        CHECK(rig.monitor->Command("launch abc"));
        CHECK(rig.monitor->Command("launch 70000"));
        CHECK(Has(rig.Text(), "usage: launch <node-id-u16>"));
        CHECK(rig.monitor->Command("list"));
        CHECK(Has(rig.Text(), "id 4: GatewayServer, operating"));
        CHECK(!rig.monitor->Command("quit"));
        CHECK(rig.monitor->done() && !rig.monitor->closed());
        CHECK(!rig.monitor->Command("list"));
        const size_t sent = SentPackets().size();
        rig.At(60000);   // done: no more traffic
        CHECK(SentPackets().size() == sent);
    }
    done("test_smc_server_control_monitor_commands_and_quit");

    // the session closes under it
    {
        MonitorRig rig(true);
        g_transport.fail_send = true;
        rig.At(6000);   // the keep-alive and the sweeps cannot be written
        CHECK(rig.monitor->closed() && rig.monitor->done());
        CHECK(Has(rig.Text(), "the session is closed"));
        CHECK(!rig.monitor->Command("list"));
    }
    done("test_smc_server_control_monitor_stops_when_the_session_closes");

    // the verb: write verb (--yes), lines only, no arguments but --no-polls
    {
        std::string text;
        g_transport.Reset();
        CHECK(RunVerb({"server-control", "monitor"}, text) == 2);
        CHECK(RunVerb({"server-control", "monitor", "--yes", "--json"}, text) == 2 && Has(text, "not JSON"));
        CHECK(RunVerb({"server-control", "monitor", "extra", "--yes"}, text) == 2 && Has(text, "usage"));
        CHECK(g_transport.sent.empty());
    }
    done("test_smc_server_control_monitor_verb_arguments");
}

}  // namespace

int run_smc_server_control_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };

    // ---- builders: one golden-bytes test per builder -------------------------------------------
    // 0x7005 / ServerControl.dll FUN_10010830: one FUN_10010830(puVar6) of a ushort id.
    CHECK(Bytes(sc::BuildFacultyPoll(0x0109), 0x7005, {0x09, 0x01}));
    done("test_smc_server_control_build_faculty_poll");

    // 0x7006 / : one FUN_10010830 of the row's leading ushort.
    CHECK(Bytes(sc::BuildLaunchRequest(0x0203), 0x7006, {0x03, 0x02}));
    done("test_smc_server_control_build_launch");

    // 0x7007 / (normal) and 0x7308 / (forced): same one-ushort body, opcode picked by the flag.
    CHECK(Bytes(sc::BuildShutdownRequest(0x0203, false), 0x7007, {0x03, 0x02}));
    CHECK(Bytes(sc::BuildShutdownRequest(0x0203, true), 0x7308, {0x03, 0x02}));
    done("test_smc_server_control_build_shutdown");

    // 0x7008 / : [u8 1 start / 2 stop][u16 node id].
    CHECK(Bytes(sc::BuildServiceStartStop(true, 0x0102), 0x7008, {0x01, 0x02, 0x01}));
    CHECK(Bytes(sc::BuildServiceStartStop(false, 0x0102), 0x7008, {0x02, 0x02, 0x01}));
    done("test_smc_server_control_build_service_start_stop");

    // 0x7009 / : a raw 2-byte store of the machine node id.
    CHECK(Bytes(sc::BuildPerfPoll(0x0004), 0x7009, {0x04, 0x00}));
    done("test_smc_server_control_build_perf_poll");

    // 0x7010 mode 0 / : [u16 shard][u8 0][u16 len][name]; "max shard name is 16 byte" -> nothing sent.
    {
        const auto p = sc::BuildShardNameChange(3, "Ab");
        CHECK(p && Bytes(*p, 0x7010, {0x03, 0x00, 0x00, 0x02, 0x00, 'A', 'b'}));
        CHECK(sc::BuildShardNameChange(3, std::string(16, 'x')).has_value());
        CHECK(!sc::BuildShardNameChange(3, std::string(17, 'x')).has_value());
    }
    done("test_smc_server_control_build_shard_name");

    // 0x7010 mode 1 / : [u16 shard][u8 1][value]; the value width is unconfirmed (u16).
    CHECK(Bytes(sc::BuildShardMaxUser(3, 0x0100), 0x7010, {0x03, 0x00, 0x01, 0x00, 0x01}));
    done("test_smc_server_control_build_shard_max_user");

    // 0x7011 / (menu) and (sweep): [u16 shard][u8 type].
    CHECK(Bytes(sc::BuildServiceTypeChange(0x0007, 2), 0x7011, {0x07, 0x00, 0x02}));
    CHECK(Bytes(sc::BuildServiceTypeChange(0x0007, 0), 0x7011, {0x07, 0x00, 0x00}));
    done("test_smc_server_control_build_service_type");

    // 0x7012 / : alloc immediately followed by send, empty body.
    CHECK(Bytes(sc::BuildShardServiceListRequest(), 0x7012, {}));
    done("test_smc_server_control_build_shard_service_list");

    // 0x7202 / 0x7205 / : opcode only.
    CHECK(Bytes(sc::BuildRefreshArticle(), 0x7202, {}));
    CHECK(Bytes(sc::BuildRefreshFranchiseIp(), 0x7205, {}));
    done("test_smc_server_control_build_refresh");

    // 0x4014 / (u32 command) and (u32 count, then one u32 per element of the int vector). The 0x7203
    // envelope is not part of the body.
    CHECK(Bytes(sc::BuildSuspectUserRequest(sc::kSuspectShow, {}), 0x4014, {0x02, 0x00, 0x00, 0x00}));
    CHECK(Bytes(sc::BuildSuspectUserRequest(sc::kSuspectShow, {1, 2}), 0x4014, {0x02, 0x00, 0x00, 0x00}));
    CHECK(Bytes(sc::BuildSuspectUserRequest(sc::kSuspectRegister, {0x01020304u, 5}), 0x4014,
                {0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x03, 0x02, 0x01, 0x05, 0x00, 0x00, 0x00}));
    CHECK(Bytes(sc::BuildSuspectUserRequest(sc::kSuspectUnregister, {}), 0x4014,
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}));
    // a list that cannot fit one frame is refused, not cut
    CHECK(sc::BuildSuspectUserRequest(sc::kSuspectRegister, std::vector<uint32_t>(2000, 1)).opcode == 0);
    CHECK(sc::BuildSuspectUserRequest(sc::kSuspectRegister, std::vector<uint32_t>(1020, 1)).opcode == 0x4014);
    done("test_smc_server_control_build_suspect_user");

    // ---- parsers --------------------------------------------------------------------------------
    // The opaque answers keep the body verbatim, accept any length, and check only the opcode.
    {
        struct Case {
            uint16_t op;
            bool (*fn)(const silkroad::net::Packet &, sc::RawAnswer &, std::string &);
        };
        const Case cases[] = {
            {0x2005, &sc::ParseTopologyPush},     {0xB005, &sc::ParseFacultyAnswer},
            {0xB006, &sc::ParseLaunchAnswer},     {0xB007, &sc::ParseShutdownAnswer},
            {0xB009, &sc::ParsePerfAnswer},       {0xB011, &sc::ParseServiceTypeAnswer},
            {0xB308, &sc::ParseForcedShutdownAnswer},
        };
        for (const Case &c : cases) {
            sc::RawAnswer a;
            std::string why;
            CHECK(c.fn(Pkt(c.op, {0x01, 0x02, 0x03}), a, why) && a.body == (std::vector<uint8_t>{0x01, 0x02, 0x03}));
            CHECK(c.fn(Pkt(c.op, {}), a, why) && a.body.empty());
            CHECK(!c.fn(Pkt(0x1234, {0x01}), a, why));
        }
    }
    done("test_smc_server_control_parse_opaque_answers");

    // 0xB008 / : u8, u8, u8, u16 in that order; trailing bytes accepted.
    {
        sc::ServiceAnswer a;
        std::string why;
        const std::vector<uint8_t> body = {0x01, 0x02, 0x03, 0x34, 0x12};
        CHECK(sc::ParseServiceAnswer(Pkt(0xB008, body), a, why));
        CHECK(a.first == 1 && a.second == 2 && a.third == 3 && a.node_id == 0x1234);
        auto longer = body;
        longer.push_back(0xff);
        CHECK(sc::ParseServiceAnswer(Pkt(0xB008, longer), a, why) && a.node_id == 0x1234);
        CHECK(AllPrefixesFail<sc::ServiceAnswer>(0xB008, body, 0, sc::ParseServiceAnswer));
        CHECK(!sc::ParseServiceAnswer(Pkt(0xB009, body), a, why));
    }
    done("test_smc_server_control_parse_service_answer");

    // 0xB010 answer
    {
        sc::ShardDataAnswer a;
        std::string why;
        // result 2: nothing else is read, so any tail is fine
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x02}), a, why) && a.failed());
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x02, 0x09, 0x09}), a, why) && a.failed());
        // mode 0: name string
        const std::vector<uint8_t> name = {0x01, 0x03, 0x00, 0x00, 0x02, 0x00, 'A', 'b'};
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, name), a, why));
        CHECK(!a.failed() && a.shard_id == 3 && a.mode == 0 && a.has_value && a.name == "Ab");
        // mode != 0: u16 max user, trailing bytes accepted
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x01, 0xE8, 0x03, 0xAA}), a, why));
        CHECK(a.mode == 1 && a.has_value && a.max_user == 1000);
        // an unknown flag bit in the mode byte still takes the numeric branch (retail: `== 0` test only)
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x80, 0x05, 0x00}), a, why) && a.max_user == 5);
        // the string reader clamps a long length to the bytes left instead of failing
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x00, 0x09, 0x00, 'x'}), a, why) && a.name == "x");
        // head only: the value is read only when the console knows the shard
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x00}), a, why) && !a.has_value);
        // a short value is has_value == false (retail reads it only for a known shard), not a failure
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x01, 0xE8}), a, why) && !a.has_value);
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x00, 0x05}), a, why) && !a.has_value);
        // truncation of the head
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB010, {}), a, why));
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB010, {0x01}), a, why));
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03}), a, why));
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00}), a, why));
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB011, name), a, why));
    }
    done("test_smc_server_control_parse_shard_data_answer");

    // 0xB012 answer
    {
        sc::ShardServiceList a;
        std::string why;
        CHECK(sc::ParseShardServiceList(Pkt(0xB012, {0x02}), a, why) && a.failed() && a.entries.empty());
        CHECK(sc::ParseShardServiceList(Pkt(0xB012, {0x01, 0x00}), a, why) && !a.failed() && a.entries.empty());
        // entry = u16 shard, u8 type, u8 more (the loop flag); the last entry ends with 0
        const std::vector<uint8_t> two = {0x01, 0x01, 0x03, 0x00, 0x01, 0x01, 0x04, 0x00, 0x02, 0x00};
        CHECK(sc::ParseShardServiceList(Pkt(0xB012, two), a, why));
        CHECK(a.entries.size() == 2 && a.entries[0].shard_id == 3 && a.entries[0].service_type == 1 &&
              a.entries[1].shard_id == 4 && a.entries[1].service_type == 2);
        // bytes after the closing 0 are ignored (retail returns out of the loop)
        auto tail = two;
        tail.push_back(0x77);
        CHECK(sc::ParseShardServiceList(Pkt(0xB012, tail), a, why) && a.entries.size() == 2);
        // truncation: every strict prefix that has not yet read the closing flag
        CHECK(!sc::ParseShardServiceList(Pkt(0xB012, {}), a, why));
        CHECK(!sc::ParseShardServiceList(Pkt(0xB012, {0x01}), a, why));
        CHECK(AllPrefixesFail<sc::ShardServiceList>(0xB012, two, 0, sc::ParseShardServiceList));
        CHECK(!sc::ParseShardServiceList(Pkt(0xB010, two), a, why));
    }
    done("test_smc_server_control_parse_shard_service_list");

    // 0xB205 / : result 1 -> u32 count; anything else -> nothing more.
    {
        sc::FranchiseAnswer a;
        std::string why;
        CHECK(sc::ParseFranchiseAnswer(Pkt(0xB205, {0x01, 0x0A, 0x00, 0x00, 0x00}), a, why) && a.ok() && a.count == 10);
        CHECK(sc::ParseFranchiseAnswer(Pkt(0xB205, {0x01, 0x01, 0x02, 0x03, 0x04, 0xEE}), a, why) &&
              a.count == 0x04030201u);
        CHECK(sc::ParseFranchiseAnswer(Pkt(0xB205, {0x02}), a, why) && !a.ok());
        CHECK(sc::ParseFranchiseAnswer(Pkt(0xB205, {0x00, 0x99}), a, why) && !a.ok());
        CHECK(!sc::ParseFranchiseAnswer(Pkt(0xB205, {}), a, why));
        CHECK(!sc::ParseFranchiseAnswer(Pkt(0xB205, {0x01}), a, why));
        CHECK(!sc::ParseFranchiseAnswer(Pkt(0xB205, {0x01, 0x0A, 0x00, 0x00}), a, why));
        CHECK(!sc::ParseFranchiseAnswer(Pkt(0xB202, {0x01, 0x0A, 0x00, 0x00, 0x00}), a, why));
    }
    done("test_smc_server_control_parse_franchise_answer");

    // 0x8014 ServerControl.dll FUN_100124d0: [u32 result][u16 shard][u32 command][u32 count] then count x u32; the
    // list is skipped when the FIRST u32 is 2. The third u32 is the command echo (2 = show), not a result.
    {
        sc::SuspectUserAnswer a;
        std::string why;
        const std::vector<uint8_t> ok = {0x07, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
                                         0x02, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00};
        CHECK(sc::ParseSuspectUserAnswer(Pkt(0x8014, ok), a, why));
        CHECK(a.result == 7 && a.shard_id == 3 && a.command == 1 && a.count == 2 && !a.failed());
        CHECK(a.jids == (std::vector<uint32_t>{10, 11}));
        auto longer = ok;
        longer.push_back(0xff);
        CHECK(sc::ParseSuspectUserAnswer(Pkt(0x8014, longer), a, why) && a.jids.size() == 2);
        // a zero count needs no list
        CHECK(sc::ParseSuspectUserAnswer(
            Pkt(0x8014, {0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), a, why) && a.count == 0 && a.jids.empty());
        // failure (result 2): the list is never walked, so the claimed count needs no bytes
        CHECK(sc::ParseSuspectUserAnswer(
            Pkt(0x8014, {2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 9, 0, 0, 0}), a, why) && a.failed() && a.jids.empty());
        // a "show" answer (command 2) that succeeded keeps its list
        CHECK(sc::ParseSuspectUserAnswer(
            Pkt(0x8014, {1, 0, 0, 0, 3, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0x0A, 0, 0, 0}), a, why) && !a.failed() &&
            a.command == 2 && a.jids == (std::vector<uint32_t>{10}));
        // truncation of the four head fields fails; a short list keeps the whole u32s and is marked truncated
        for (size_t n = 0; n < 14; ++n) {
            CHECK(!sc::ParseSuspectUserAnswer(Pkt(0x8014, std::vector<uint8_t>(ok.begin(), ok.begin() + n)), a, why));
        }
        CHECK(sc::ParseSuspectUserAnswer(Pkt(0x8014, std::vector<uint8_t>(ok.begin(), ok.begin() + 20)), a, why));
        CHECK(a.truncated && a.jids == (std::vector<uint32_t>{10}));
        CHECK(sc::ParseSuspectUserAnswer(
            Pkt(0x8014, {0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}), a, why) && a.truncated && a.jids.empty());
        CHECK(sc::ParseSuspectUserAnswer(Pkt(0x8014, ok), a, why) && !a.truncated);
        CHECK(!sc::ParseSuspectUserAnswer(Pkt(0xB014, ok), a, why));
    }
    done("test_smc_server_control_parse_suspect_user_answer");

    // 0xB202 ServerControl.dll 0x10011e30: [u16 node id][u8 result]. The live answer {04 00 01} is node 4, refreshed.
    {
        sc::ArticleAnswer a;
        std::string why;
        CHECK(sc::ParseArticleAnswer(Pkt(0xB202, {0x04, 0x00, 0x01}), a, why) && a.node_id == 4 && a.result == 1 && a.ok());
        CHECK(sc::ParseArticleAnswer(Pkt(0xB202, {0x01, 0x00, 0x02}), a, why) && a.node_id == 1 && !a.ok());
        CHECK(!sc::ParseArticleAnswer(Pkt(0xB202, {0x04, 0x00}), a, why));
        CHECK(!sc::ParseArticleAnswer(Pkt(0xB203, {0x04, 0x00, 0x01}), a, why));
    }
    done("test_smc_server_control_parse_article_answer");

    // 0x7011: 0 operating, 1 examine, 2 hidden (the literals of the console's menu, ServerControl.dll menu ids 0x10-0x12).
    CHECK(sc::kTypeOperating == 0 && sc::kTypeExamine == 1 && sc::kTypeHidden == 2);
    CHECK(Bytes(sc::BuildServiceTypeChange(7, sc::kTypeHidden), 0x7011, {0x07, 0x00, 0x02}));
    done("test_smc_server_control_service_type_values");

    // ---- the sweeps (FUN_10011500 / FUN_10011546): only nodes in state 4 or 5 are probed, the three management modules never ----
    {
        std::vector<sc::SmcNode> nodes = SweepNodes();
        const std::vector<silkroad::net::Packet> polls = sc::FacultySweep(nodes);
        CHECK(polls.size() == 2);
        CHECK(Bytes(polls[0], 0x7005, {0x0a, 0x00}) && Bytes(polls[1], 0x7005, {0x0b, 0x00}));
        // the counter of a probed node counts up, the counter of a node that is not probed is reset
        CHECK(nodes[4].pending_probes == 1 && nodes[5].pending_probes == 1);
        nodes[3].pending_probes = 7;   // node 9, offline
        sc::FacultySweep(nodes);
        CHECK(nodes[4].pending_probes == 2 && nodes[3].pending_probes == 0);
        // the management modules are skipped by kind even when they are up
        CHECK(nodes[0].pending_probes == 0 && nodes[1].pending_probes == 0 && nodes[2].pending_probes == 0);
        // PerfSweep: one 0x7009 per machine record in state 4 or 5
        const std::vector<sc::SmcNode> machines = {MakeNode(2, 5, sc::SmcModuleKind::MachineManager), MakeNode(3, 8, sc::SmcModuleKind::MachineManager),
                                                   MakeNode(4, 4, sc::SmcModuleKind::MachineManager)};
        const std::vector<silkroad::net::Packet> perf = sc::PerfSweep(machines);
        CHECK(perf.size() == 2 && Bytes(perf[0], 0x7009, {0x02, 0x00}) && Bytes(perf[1], 0x7009, {0x04, 0x00}));
        CHECK(sc::PerfSweep({}).empty());
    }
    done("test_smc_server_control_sweeps_probe_only_nodes_in_state_4_or_5");

    // plugin init: exactly one 0x7012, nothing else
    {
        const std::vector<silkroad::net::Packet> init = sc::PluginInitFrames();
        CHECK(init.size() == 1 && Bytes(init[0], 0x7012, {}));
    }
    done("test_smc_server_control_plugin_init_is_one_0x7012");

    // ---- the command locks: one watchdog across commands, expiring on the clock ------------------------------------------
    {   // launch: 10000 ms (FUN_100078e0(id, 10000))
        const std::vector<sc::SmcNode> nodes = SweepNodes();
        sc::SmcCommandWatchdogs wd;
        silkroad::net::Packet req;
        CHECK(sc::PrepareLaunch(nodes[3], nodes, wd, 500, req) == sc::SmcRefusal::None);
        CHECK(Bytes(req, 0x7006, {0x09, 0x00}) && wd.IsLocked(9));
        silkroad::net::Packet second;
        CHECK(sc::PrepareLaunch(nodes[3], nodes, wd, 10499, second) == sc::SmcRefusal::ControlLocked && second.opcode == 0);
        CHECK(wd.Expire(10499).empty() && wd.IsLocked(9));
        CHECK(wd.Expire(10500) == std::vector<uint16_t>{9} && !wd.IsLocked(9));
        CHECK(sc::PrepareLaunch(nodes[3], nodes, wd, 10500, second) == sc::SmcRefusal::None && second.opcode == 0x7006);
        // the lock is per node: another offline node is not held
        CHECK(sc::PrepareLaunch(nodes[6], nodes, wd, 10501, req) == sc::SmcRefusal::None);
        // the answer releases the lock before the window ends
        wd.Release(9);
        CHECK(!wd.IsLocked(9) && wd.IsLocked(12));
        CHECK(sc::PrepareLaunch(nodes[3], nodes, wd, 10502, req) == sc::SmcRefusal::None);
    }
    done("test_smc_server_control_launch_lock_is_10_seconds_per_node");
    {   // shutdown 10000 ms, forced 60000 ms
        const std::vector<sc::SmcNode> nodes = SweepNodes();
        sc::SmcCommandWatchdogs wd;
        silkroad::net::Packet req;
        CHECK(sc::PrepareShutdown(nodes[4], nodes, wd, 1000, false, req) == sc::SmcRefusal::None && Bytes(req, 0x7007, {0x0a, 0x00}));
        CHECK(sc::PrepareShutdown(nodes[4], nodes, wd, 10999, false, req) == sc::SmcRefusal::ControlLocked);
        CHECK(wd.Expire(11000) == std::vector<uint16_t>{10});
        CHECK(sc::PrepareShutdown(nodes[4], nodes, wd, 11000, true, req) == sc::SmcRefusal::None && Bytes(req, 0x7308, {0x0a, 0x00}));
        CHECK(wd.Expire(70999).empty() && wd.IsLocked(10));
        CHECK(sc::PrepareShutdown(nodes[4], nodes, wd, 70999, true, req) == sc::SmcRefusal::ControlLocked);
        CHECK(wd.Expire(71000) == std::vector<uint16_t>{10});
        // the windows are the retail ones
        CHECK(sc::kSmcLaunchWatchdogMs == 10000 && sc::kSmcShutdownWatchdogMs == 10000 && sc::kSmcForcedShutdownWatchdogMs == 60000 &&
              sc::kSmcServiceWatchdogMs == 1000 && sc::kSmcPluginTimerMs == 5000);
    }
    done("test_smc_server_control_shutdown_locks_are_10_and_60_seconds");
    {   // start / stop service: state 4, and a GatewayServer when the node has no shard; 1000 ms per node
        std::vector<sc::SmcNode> nodes = SweepNodes();
        nodes[4].gateway = true;    // node 10, no shard
        nodes[4].state = 4;
        nodes[5].shard_id = 1;      // node 11, state 4
        sc::SmcCommandWatchdogs wd;
        silkroad::net::Packet req;
        const auto passed_by = [&](sc::SmcNode n) {
            return sc::PrepareServiceStartStop(n, wd, 0, true, req) == sc::SmcRefusal::ServiceNotSent && req.opcode == 0 && !wd.IsLocked(n.id);
        };
        CHECK(passed_by(nodes[3]));   // offline
        sc::SmcNode n = nodes[4];
        n.state = 5;
        CHECK(passed_by(n));          // gateway in state 5
        n.state = 4;
        n.gateway = false;
        CHECK(passed_by(n));          // no shard and not a gateway
        n = nodes[5];
        n.state = 5;
        CHECK(passed_by(n));          // shard node in state 5
        n.state = 4;
        n.kind = sc::SmcModuleKind::MachineManager;
        CHECK(passed_by(n));
        n.kind = sc::SmcModuleKind::Certification;
        CHECK(passed_by(n));
        CHECK(sc::PrepareServiceStartStop(nodes[4], wd, 100, true, req) == sc::SmcRefusal::None && Bytes(req, 0x7008, {0x01, 0x0a, 0x00}));
        CHECK(sc::PrepareServiceStartStop(nodes[4], wd, 1099, false, req) == sc::SmcRefusal::StopControlLocked);
        CHECK(sc::PrepareServiceStartStop(nodes[4], wd, 1099, true, req) == sc::SmcRefusal::StartControlLocked);
        CHECK(sc::PrepareServiceStartStop(nodes[5], wd, 1099, false, req) == sc::SmcRefusal::None && Bytes(req, 0x7008, {0x02, 0x0b, 0x00}));
        CHECK(wd.Expire(1100) == std::vector<uint16_t>{10});
        CHECK(sc::PrepareServiceStartStop(nodes[4], wd, 1100, false, req) == sc::SmcRefusal::None);
        CHECK(std::string(sc::SmcRefusalText(sc::SmcRefusal::StartControlLocked)) == "start service failed : ^3%d:^4%s ^0- ^2control locked");
        CHECK(std::string(sc::SmcRefusalText(sc::SmcRefusal::StopControlLocked)) == "stop service failed : ^3%d:^4%s ^0- ^2control locked");
    }
    done("test_smc_server_control_service_lock_is_1000_ms_per_node");

    // ---- the answer decoders the console uses to release a lock and to count probes -------------------------------------------
    {
        sc::FacultyReply f;
        std::string why;
        CHECK(sc::DecodeFacultyAnswer(Pkt(0xB005, {0x01, 0x0a, 0x00, 0x2c, 0x01, 0x00, 0x00}), f, why));
        CHECK(f.ok() && f.node_id == 10 && f.has_round_trip && f.round_trip_ms == 300);
        CHECK(sc::DecodeFacultyAnswer(Pkt(0xB005, {0x02, 0x0a, 0x00}), f, why) && !f.ok() && f.node_id == 10 && !f.has_round_trip);
        CHECK(!sc::DecodeFacultyAnswer(Pkt(0xB005, {0x01, 0x0a}), f, why));
        CHECK(!sc::DecodeFacultyAnswer(Pkt(0xB006, {0x01, 0x0a, 0x00}), f, why));
        sc::PerfReply p;
        std::vector<uint8_t> perf = {0x01, 0x04, 0x00};
        perf.resize(3 + 32, 0);
        CHECK(sc::DecodePerfAnswer(Pkt(0xB009, perf), p, why) && p.ok() && p.machine_id == 4);
        CHECK(sc::DecodePerfAnswer(Pkt(0xB009, {0x02, 0x01, 0x04, 0x00}), p, why) && !p.ok() && p.reason == 1 && p.machine_id == 4);
        CHECK(!sc::DecodePerfAnswer(Pkt(0xB009, {0x02, 0x01, 0x04}), p, why));
        CHECK(!sc::DecodePerfAnswer(Pkt(0xB009, {}), p, why));
        sc::CommandReply c;
        for (uint16_t op : {0xB006, 0xB007, 0xB308}) {
            CHECK(sc::DecodeCommandAnswer(Pkt(op, {0x01, 0x03, 0x00}), op, c, why) && c.ok() && c.node_id == 3);
            CHECK(sc::DecodeCommandAnswer(Pkt(op, {0x02, 0x03, 0x09, 0x00}), op, c, why) && !c.ok() && c.reason == 3 && c.node_id == 9);
            CHECK(!sc::DecodeCommandAnswer(Pkt(op, {0x02, 0x03, 0x09}), op, c, why));
            CHECK(!sc::DecodeCommandAnswer(Pkt(op, {0x01, 0x03}), op, c, why));
            CHECK(!sc::DecodeCommandAnswer(Pkt(0x1234, {0x01, 0x03, 0x00}), op, c, why));
        }
    }
    done("test_smc_server_control_decode_answers");

    // 0x2005 kind 1: [kinds][skip][marker] then { u16 id, u32 state, marker } until the marker is 2
    {
        std::vector<sc::TopologyState> st;
        std::string why;
        const std::vector<uint8_t> two = {0x01, 0x00, 0x01, 0x04, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x09, 0x00, 0x08, 0x00, 0x00, 0x00, 0x02};
        CHECK(sc::DecodeTopologyStates(Pkt(0x2005, two), st, why));
        CHECK(st.size() == 2 && st[0].module_id == 4 && st[0].state == 5 && st[1].module_id == 9 && st[1].state == 8);
        CHECK(sc::DecodeTopologyStates(Pkt(0x2005, {0x01, 0x00, 0x02}), st, why) && st.empty());
        CHECK(sc::DecodeTopologyStates(Pkt(0x2005, {0x02, 0x00, 0x02}), st, why) && st.empty());
        CHECK(AllPrefixesFail<std::vector<sc::TopologyState>>(0x2005, two, 0, sc::DecodeTopologyStates));
        CHECK(!sc::DecodeTopologyStates(Pkt(0x2006, two), st, why));
    }
    done("test_smc_server_control_decode_topology_states");

    // the reason texts of the console's tables, and the watchdog map's "any window open"
    CHECK(std::string(sc::LaunchFailureReason(2)) == "invalid path : create process failed" && std::string(sc::LaunchFailureReason(9)) == "unknown reason");
    CHECK(std::string(sc::ShutdownFailureReason(2)) == "cannot find process" && std::string(sc::ShutdownFailureReason(0)) == "invalid server id");
    CHECK(std::string(sc::ServiceFailureReason(1)) == "relaymsg failed" && std::string(sc::ServiceFailureReason(7)) == "unknown reason");
    CHECK(std::string(sc::ServiceOperationText(1)) == "START_SERVICE" && std::string(sc::ServiceOperationText(2)) == "STOP_SERVICE" &&
          std::string(sc::ServiceOperationText(0)) == "abnormal condition");
    {
        sc::SmcCommandWatchdogs wd;
        CHECK(!wd.Any());
        wd.Arm(3, 1000, 0);
        CHECK(wd.Any());
        wd.Release(3);
        CHECK(!wd.Any());
    }
    done("test_smc_server_control_reason_texts");

    run_server_control_verb_tests(done);
    run_monitor_tests(done);

    return 0;
}
