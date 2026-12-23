// server_control: the long-running console (`server-control monitor`). See server_control_monitor.h.

#include "plugins/server_control_monitor.h"

#include "cli.h"
#include "plugins/server_control_common.h"
#include "text_safe.h"

#include <chrono>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <ostream>
#include <thread>
#include <utility>

namespace silkroad::smc::server_control {

namespace {

constexpr size_t kNoIndex = static_cast<size_t>(-1);

uint64_t SteadyMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

std::vector<std::string> SplitWords(const std::string &line) {
    std::vector<std::string> words;
    std::string word;
    for (char c : line) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            if (!word.empty()) words.push_back(word);
            word.clear();
        } else {
            word.push_back(c);
        }
    }
    if (!word.empty()) words.push_back(word);
    return words;
}

bool ParseNodeId(const std::string &text, uint16_t &id) {
    if (text.empty() || text.size() > 5) return false;
    uint32_t v = 0;
    for (char c : text) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<uint32_t>(c - '0');
    }
    if (v > 0xffff) return false;
    id = static_cast<uint16_t>(v);
    return true;
}

bool IsGatedCommand(const std::string &c) {
    return c == "launch" || c == "shutdown" || c == "kill" || c == "start-service" || c == "stop-service";
}

}  // namespace

Monitor::Monitor(Link &link, std::ostream &out, std::function<uint64_t()> now, const MonitorOptions &options)
    : link_(link), out_(out), now_(std::move(now)), options_(options), scope_(link) {}

void Monitor::Say(const std::string &line) { out_ << line << std::endl; }

bool Monitor::SendPlugin(const silkroad::net::Packet &packet) {
    if (closed_) return false;
    if (!link_.Send(packet)) {
        Close();
        return false;
    }
    return true;
}

bool Monitor::SendStatus(const silkroad::net::Packet &packet) {
    if (closed_) return false;
    if (!link_.SendDirect(packet)) {
        Close();
        return false;
    }
    return true;
}

void Monitor::Close() {
    if (closed_) return;
    closed_ = true;
    Say("monitor: the session is closed");
}

size_t Monitor::IndexOf(uint16_t id) const {
    for (size_t i = 0; i < servers_.size(); ++i) {
        if (servers_[i].id == id) return i;
    }
    return kNoIndex;
}

std::string Monitor::NameOf(uint16_t id) const {
    const size_t i = IndexOf(id);
    if (i == kNoIndex) return Cat("node ", id);
    return Cat("node ", id, " ", servers_[i].program.empty() ? std::string("(unknown program)") : SafeText(servers_[i].program));
}

void Monitor::SetState(size_t index, uint32_t state) {
    if (servers_[index].state == state) return;
    Say(NameOf(servers_[index].id) + ": " + ServerStateText(servers_[index].state) + " -> " + ServerStateText(state));
    servers_[index].state = state;
    nodes_[index].state = static_cast<int>(state);
}

void Monitor::Install(uint16_t opcode, void (Monitor::*handler)(const silkroad::net::Packet &)) {
    scope_.Add(opcode);
    link_.On(opcode, [this, handler](const silkroad::net::Packet &p) { (this->*handler)(p); });
}

void Monitor::Start() {
    if (started_) return;
    started_ = true;
    const uint64_t now = now_();
    next_status_ms_ = now + options_.status_tick_ms;
    next_plugin_ms_ = now + options_.plugin_timer_ms;

    // Handlers first, so a push that lands right after this is not lost.
    Install(kOpArchitecture, &Monitor::OnArchitecture);
    Install(kOpTopologyPush, &Monitor::OnTopology);
    Install(kOpFacultyAnswer, &Monitor::OnFaculty);
    Install(kOpPerfAnswer, &Monitor::OnPerf);
    Install(kOpLaunchAnswer, &Monitor::OnLaunch);
    Install(kOpShutdownAnswer, &Monitor::OnShutdown);
    Install(kOpForcedShutdownAnswer, &Monitor::OnForcedShutdown);
    Install(kOpServiceAnswer, &Monitor::OnService);
    Install(kOpShardServiceListAnswer, &Monitor::OnShardServices);
    Install(kOpUserPoll, &Monitor::OnUsers);

    // plugin_init: exactly what the console sends when the plugin loads (FUN_10013160).
    for (const silkroad::net::Packet &p : PluginInitFrames()) {
        if (!SendPlugin(p)) return;
    }
    // What arrived before the handlers existed: the list and the first state push right after the login.
    silkroad::net::Packet held;
    if (link_.TakeUnhandled(kOpArchitecture, held)) OnArchitecture(held);
    if (link_.TakeUnhandled(kOpTopologyPush, held)) OnTopology(held);
    list_requested_ = !have_list_;   // the login already asked for the list; its answer is on the way
    Say(Cat("monitor: running (plugin timer ", options_.plugin_timer_ms, " ms, status tick ", options_.status_tick_ms,
            " ms); type help or quit"));
}

void Monitor::Step(int wait_ms) {
    if (done() || !started_) return;
    if (link_.Pump(wait_ms)) {
        for (int i = 0; i < 64 && link_.Pump(0); ++i) {
        }
    }
    if (!link_.connected()) {
        Close();
        return;
    }
    Tick();
}

void Monitor::ExpireLocks() {
    for (uint16_t id : watchdogs_.Expire(static_cast<uint32_t>(now_()))) {
        Say(NameOf(id) + ": no answer within the window, control lock released");
    }
}

void Monitor::Tick() {
    if (!started_ || closed_) return;
    const uint64_t now = now_();
    ExpireLocks();
    if (now >= next_status_ms_) {
        next_status_ms_ = now + options_.status_tick_ms;
        SendStatus(BuildUserPollRequest());
    }
    if (!closed_ && now >= next_plugin_ms_) {
        next_plugin_ms_ = now + options_.plugin_timer_ms;
        RunSweeps();
    }
}

// FUN_10011500 (faculty) and FUN_10011546 (performance), one pass each per plugin timer.
void Monitor::RunSweeps() {
    for (const silkroad::net::Packet &p : FacultySweep(nodes_)) {
        if (!SendPlugin(p)) return;
    }
    std::vector<SmcNode> machines;
    for (const SmcNode &n : nodes_) {
        if (n.kind == SmcModuleKind::MachineManager) machines.push_back(n);
    }
    for (const silkroad::net::Packet &p : PerfSweep(machines)) {
        if (!SendPlugin(p)) return;
    }
}

// ---- what arrives ------------------------------------------------------------------------------------------------------

void Monitor::OnArchitecture(const silkroad::net::Packet &packet) {
    list_requested_ = false;
    Architecture arch;
    std::string why;
    if (!ParseArchitecture(packet, arch, why)) {
        Say("monitor: a malformed 0xB002 was ignored: " + why);
        return;
    }
    std::vector<ServerProcess> fresh = arch.Servers();
    std::vector<SmcNode> nodes;
    nodes.reserve(fresh.size());
    for (const ServerProcess &s : fresh) {
        SmcNode n = ToNode(s);
        const size_t old = IndexOf(s.id);
        if (old != kNoIndex) {
            n.pending_probes = nodes_[old].pending_probes;
            if (servers_[old].state != s.state) {
                Say(Cat("node ", s.id, " ", SafeText(s.program), ": ", ServerStateText(servers_[old].state), " -> ", ServerStateText(s.state)));
            }
        } else if (have_list_) {
            Say(Cat("node ", s.id, " ", SafeText(s.program), ": appeared, ", ServerStateText(s.state)));
        }
        nodes.push_back(n);
    }
    if (have_list_) {
        for (const ServerProcess &old : servers_) {
            bool kept = false;
            for (const ServerProcess &s : fresh) kept = kept || s.id == old.id;
            if (!kept) Say(Cat("node ", old.id, " ", SafeText(old.program), ": removed from the server list"));
        }
    }
    servers_ = std::move(fresh);
    nodes_ = std::move(nodes);
    if (!have_list_) {
        have_list_ = true;
        Say(Cat("server list: ", servers_.size(), " process(es)"));
    }
}

// 0x2005 kind 1: module state changes. A module the list does not know asks for a fresh list.
void Monitor::OnTopology(const silkroad::net::Packet &packet) {
    std::vector<TopologyState> states;
    std::string why;
    if (!DecodeTopologyStates(packet, states, why)) {
        Say("monitor: a malformed 0x2005 was ignored: " + why);
        return;
    }
    bool unknown = false;
    for (const TopologyState &s : states) {
        const size_t i = IndexOf(s.module_id);
        if (i == kNoIndex) unknown = true;
        else SetState(i, s.state);
    }
    if (unknown && !list_requested_) {
        list_requested_ = true;
        SendStatus(BuildArchitectureRequest());   // 0x7002 goes straight to the net engine
    }
}

void Monitor::OnFaculty(const silkroad::net::Packet &packet) {
    FacultyReply r;
    std::string why;
    if (!DecodeFacultyAnswer(packet, r, why)) {
        Say("monitor: a malformed 0xB005 was ignored: " + why);
        return;
    }
    // An answer, good or bad, ends the unanswered-probe count of that node (the console's own handler is not decompiled; this is the
    // meaning of the counter FUN_10011500 raises per probe).
    const size_t i = IndexOf(r.node_id);
    if (i != kNoIndex) nodes_[i].pending_probes = 0;
    if (!options_.print_polls) return;
    if (r.ok() && r.has_round_trip) Say("faculty " + NameOf(r.node_id) + ": ok, " + std::to_string(r.round_trip_ms) + " ms");
    else if (r.ok()) Say("faculty " + NameOf(r.node_id) + ": ok");
    else Say("faculty " + NameOf(r.node_id) + ": failed (result " + std::to_string(r.result) + ")");
}

void Monitor::OnPerf(const silkroad::net::Packet &packet) {
    PerfReply r;
    std::string why;
    if (!DecodePerfAnswer(packet, r, why)) {
        Say("monitor: a malformed 0xB009 was ignored: " + why);
        return;
    }
    if (!options_.print_polls) return;
    if (r.ok()) Say("perf machine " + NameOf(r.machine_id) + ": ok, " + std::to_string(packet.body.size() - 3) + " counter byte(s)");
    else Say("perf machine " + NameOf(r.machine_id) + ": failed (reason " + std::to_string(r.reason) + ")");
}

// Launch, shutdown and forced shutdown: the answer names the node, which closes its lock window.
void Monitor::OnCommandAnswer(const silkroad::net::Packet &packet, uint16_t opcode, const char *what,
                              const char *(*reason)(uint8_t)) {
    CommandReply r;
    std::string why;
    if (!DecodeCommandAnswer(packet, opcode, r, why)) {
        Say(Cat("monitor: a malformed ", what, " answer was ignored: ", why));
        return;
    }
    watchdogs_.Release(r.node_id);
    if (r.ok()) Say(Cat(what, " ", NameOf(r.node_id), ": done"));
    else if (reason != nullptr) Say(Cat(what, " ", NameOf(r.node_id), ": failed, ", reason(r.reason)));
    else Say(Cat(what, " ", NameOf(r.node_id), ": failed (reason ", unsigned(r.reason), ")"));
}

void Monitor::OnLaunch(const silkroad::net::Packet &p) { OnCommandAnswer(p, kOpLaunchAnswer, "launch", &LaunchFailureReason); }
void Monitor::OnShutdown(const silkroad::net::Packet &p) { OnCommandAnswer(p, kOpShutdownAnswer, "shutdown", &ShutdownFailureReason); }
void Monitor::OnForcedShutdown(const silkroad::net::Packet &p) { OnCommandAnswer(p, kOpForcedShutdownAnswer, "kill", nullptr); }

void Monitor::OnService(const silkroad::net::Packet &packet) {
    ServiceAnswer r;
    std::string why;
    if (!ParseServiceAnswer(packet, r, why)) {
        Say("monitor: a malformed 0xB008 answer was ignored: " + why);
        return;
    }
    watchdogs_.Release(r.node_id);
    if (r.first == kResultSuccess) {
        Say(Cat("service ", NameOf(r.node_id), ": operate [", ServiceOperationText(r.third), "] success"));
    } else {
        Say(Cat("service ", NameOf(r.node_id), ": operate [", ServiceOperationText(r.third), "] failed, ", ServiceFailureReason(r.second)));
    }
}

void Monitor::OnShardServices(const silkroad::net::Packet &packet) {
    ShardServiceList r;
    std::string why;
    if (!ParseShardServiceList(packet, r, why)) {
        Say("monitor: a malformed 0xB012 was ignored: " + why);
        return;
    }
    if (r.failed()) {
        Say("shard services: query shard service type failed");
        return;
    }
    Say(Cat("shard services: ", r.entries.size(), " shard(s)"));
    for (const ShardServiceEntry &e : r.entries) Say(Cat("  shard ", e.shard_id, " service type ", unsigned(e.service_type)));
}

// 0xB204 comes every status tick; a line only when the numbers changed.
void Monitor::OnUsers(const silkroad::net::Packet &packet) {
    UserPoll poll;
    std::string why;
    if (!ParseUserPoll(packet, poll, why)) {
        Say("monitor: a malformed 0xB204 was ignored: " + why);
        return;
    }
    std::string text = Cat("users: total ", poll.total, ", second ", poll.second, ", third ", poll.third);
    for (const UserPoll::Shard &s : poll.shards) text += Cat(", shard ", s.id, ": ", s.users);
    if (text == last_users_) return;
    last_users_ = text;
    Say(text);
}

// ---- what is typed ------------------------------------------------------------------------------------------------------

void Monitor::PrintList() {
    if (!have_list_) {
        Say("no server list yet");
        return;
    }
    for (size_t i = 0; i < servers_.size(); ++i) {
        const ServerProcess &s = servers_[i];
        Say(Cat("  id ", s.id, ": ", s.program.empty() ? std::string("unknown program") : SafeText(s.program), ", ",
                ServerStateText(s.state), watchdogs_.IsLocked(s.id) ? ", control locked" : "",
                nodes_[i].pending_probes != 0 ? Cat(", ", nodes_[i].pending_probes, " unanswered probe(s)") : std::string()));
    }
}

void Monitor::Gated(const std::string &verb, uint16_t id) {
    const size_t i = IndexOf(id);
    if (i == kNoIndex) {
        Say(Cat("refused: node ", id, " is not in the server list; nothing was sent"));
        return;
    }
    const SmcNode node = nodes_[i];
    const uint32_t now = static_cast<uint32_t>(now_());
    silkroad::net::Packet request;
    SmcRefusal refusal = SmcRefusal::None;
    uint32_t window = kSmcServiceWatchdogMs;
    if (verb == "launch") {
        refusal = PrepareLaunch(node, nodes_, watchdogs_, now, request);
        window = kSmcLaunchWatchdogMs;
    } else if (verb == "shutdown") {
        refusal = PrepareShutdown(node, nodes_, watchdogs_, now, false, request);
        window = kSmcShutdownWatchdogMs;
    } else if (verb == "kill") {
        refusal = PrepareShutdown(node, nodes_, watchdogs_, now, true, request);
        window = kSmcForcedShutdownWatchdogMs;
    } else {
        refusal = PrepareServiceStartStop(node, watchdogs_, now, verb == "start-service", request);
    }
    if (refusal == SmcRefusal::ServiceNotSent) {
        Say(Cat(verb, " ", NameOf(id), ": nothing was sent"));
        return;
    }
    if (refusal != SmcRefusal::None) {
        Say("refused: " + RefusalMessage(refusal, servers_[i]) + "; nothing was sent");
        return;
    }
    if (!SendPlugin(request)) {
        watchdogs_.Release(id);
        return;
    }
    Say(Cat(verb, " ", NameOf(id), ": sent, control locked for ", window, " ms"));
}

bool Monitor::Command(const std::string &line) {
    if (done()) return false;
    ExpireLocks();
    const std::vector<std::string> words = SplitWords(line);
    if (words.empty()) return true;
    const std::string &c = words[0];
    if (c == "quit" || c == "exit") {
        quit_ = true;
        Say("monitor: bye");
        return false;
    }
    if (c == "help") {
        Say("commands: launch|shutdown|kill|start-service|stop-service <node-id>, list, help, quit");
        return true;
    }
    if (c == "list" || c == "status") {
        PrintList();
        return true;
    }
    if (IsGatedCommand(c)) {
        uint16_t id = 0;
        if (words.size() != 2 || !ParseNodeId(words[1], id)) {
            Say("usage: " + c + " <node-id-u16>");
            return true;
        }
        Gated(c, id);
        return true;
    }
    Say("unknown command '" + SafeText(c) + "'; type help");
    return true;
}

// ---- the verb --------------------------------------------------------------------------------------------------------------

namespace {

// stdin, read on its own thread so the pump never waits for a keystroke. The state outlives the thread's owner: the thread may still
// sit in a blocking read when the verb returns.
struct InputState {
    std::mutex mu;
    std::deque<std::string> lines;
    bool eof = false;
};

}  // namespace

int RunMonitor(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    MonitorOptions options;
    for (const std::string &a : args) {
        if (a == "--json") return Fail(out, false, "server-control", "monitor", "monitor prints lines, not JSON", 2);
        if (a == "--no-polls") options.print_polls = false;
        else return Fail(out, false, "server-control", "monitor", "usage: server-control monitor [--no-polls]   (commands are read from stdin)", 2);
    }
    auto input = std::make_shared<InputState>();
    std::thread([input] {
        std::string line;
        while (std::getline(std::cin, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            std::lock_guard<std::mutex> lock(input->mu);
            input->lines.push_back(line);
        }
        std::lock_guard<std::mutex> lock(input->mu);
        input->eof = true;
    }).detach();

    Monitor monitor(link, out, SteadyMs, options);
    monitor.Start();
    bool ended_input = false;
    while (!monitor.done()) {
        monitor.Step(50);
        std::deque<std::string> typed;
        bool eof = false;
        {
            std::lock_guard<std::mutex> lock(input->mu);
            typed.swap(input->lines);
            eof = input->eof;
        }
        for (const std::string &line : typed) {
            if (!monitor.Command(line)) break;
        }
        if (eof && !ended_input) {
            ended_input = true;
            out << "monitor: end of input; waiting for the open commands" << std::endl;
        }
        if (ended_input && !monitor.HasOpenLocks()) break;
    }
    return monitor.closed() ? 1 : 0;
}

}  // namespace silkroad::smc::server_control
