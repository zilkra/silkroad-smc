#pragma once

// server_control: the long-running console. `monitor` stays connected to the GlobalManager and does on a real clock what the
// retail ServerControl plugin does while its window is open: the plugin-init frames at connect, the faculty and performance
// sweeps on the plugin timer, the 0x7204 status poll on the console's 1666 ms tick (the 0x2002 keep-alive is the Link's), and
// one command watchdog across the launch / shutdown / kill / start-service / stop-service commands typed on stdin.

#include "silkroad/smc/link.h"
#include "silkroad/smc/plugins/server_control.h"

#include <cstdint>
#include <functional>
#include <iosfwd>
#include <string>
#include <vector>

namespace silkroad::smc::server_control {

constexpr uint32_t kMonitorStatusTickMs = 1666;   // SMC.exe FUN_00423770: timeSetEvent(0x682 ...); docs/console-session.md a4

struct MonitorOptions {
    uint32_t plugin_timer_ms = kSmcPluginTimerMs;   // the faculty and performance sweeps
    uint32_t status_tick_ms = kMonitorStatusTickMs;   // the 0x7204 poll
    bool print_polls = true;   // one line per faculty / performance answer
};

// One long-running console. Single-threaded: Step, Tick and Command are called from one thread; the Link's handlers run
// inside Step. `now` is a millisecond clock (the same one given to Link::SetClock when a test fakes time).
class Monitor {
public:
    Monitor(Link &link, std::ostream &out, std::function<uint64_t()> now, const MonitorOptions &options = MonitorOptions());
    Monitor(const Monitor &) = delete;
    Monitor &operator=(const Monitor &) = delete;

    // Installs the answer handlers, sends the plugin-init frames (0x7012) and arms the timers.
    void Start();
    // Waits up to `wait_ms` for frames (the Link sends a due 0x2002 first), delivers what arrived, then runs Tick.
    void Step(int wait_ms);
    // The timers: lock windows that elapsed, the 0x7204 poll, the sweeps. Safe to call at any rate.
    void Tick();
    // One typed line. false once the monitor is done (quit, or the session closed).
    bool Command(const std::string &line);

    bool done() const { return quit_ || closed_; }
    bool closed() const { return closed_; }
    bool HasOpenLocks() const { return watchdogs_.Any(); }
    bool IsLocked(uint16_t node_id) const { return watchdogs_.IsLocked(node_id); }
    const std::vector<SmcNode> &nodes() const { return nodes_; }

private:
    void Say(const std::string &line);
    bool SendPlugin(const silkroad::net::Packet &packet);   // counts as keep-alive activity
    bool SendStatus(const silkroad::net::Packet &packet);   // does not
    void Close();
    size_t IndexOf(uint16_t id) const;
    std::string NameOf(uint16_t id) const;
    void SetState(size_t index, uint32_t state);
    void ExpireLocks();
    void RunSweeps();
    void Gated(const std::string &verb, uint16_t id);
    void PrintList();
    void Install(uint16_t opcode, void (Monitor::*handler)(const silkroad::net::Packet &));

    void OnArchitecture(const silkroad::net::Packet &packet);
    void OnTopology(const silkroad::net::Packet &packet);
    void OnFaculty(const silkroad::net::Packet &packet);
    void OnPerf(const silkroad::net::Packet &packet);
    void OnLaunch(const silkroad::net::Packet &packet);
    void OnShutdown(const silkroad::net::Packet &packet);
    void OnForcedShutdown(const silkroad::net::Packet &packet);
    void OnService(const silkroad::net::Packet &packet);
    void OnShardServices(const silkroad::net::Packet &packet);
    void OnUsers(const silkroad::net::Packet &packet);
    void OnCommandAnswer(const silkroad::net::Packet &packet, uint16_t opcode, const char *what, const char *(*reason)(uint8_t));

    Link &link_;
    std::ostream &out_;
    std::function<uint64_t()> now_;
    MonitorOptions options_;
    HandlerScope scope_;
    SmcCommandWatchdogs watchdogs_;   // ONE map for every command, keyed by node id
    std::vector<ServerProcess> servers_;
    std::vector<SmcNode> nodes_;      // parallel to servers_
    bool started_ = false;
    bool have_list_ = false;
    bool list_requested_ = false;
    bool quit_ = false;
    bool closed_ = false;
    uint64_t next_status_ms_ = 0;
    uint64_t next_plugin_ms_ = 0;
    std::string last_users_;
};

// The `server-control monitor` verb: a Monitor on the real clock, stdin as the command line. 0 on quit or end of input
// (after every open lock has been answered or has expired), 1 when the session closed.
int RunMonitor(Link &link, const std::vector<std::string> &args, std::ostream &out);

}  // namespace silkroad::smc::server_control
