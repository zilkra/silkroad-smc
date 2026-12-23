#pragma once
// the SMC console's (ServerControl.dll) CLIENT-to-GlobalManager side, as pure
// codec + policy. The GlobalManager end of these frames lives in smc_session.cpp (0x7005/0x7009/0x7012 are
// test harness, the Command product or a future SMC stand-in emits EXACTLY the bytes retail's console does.
//
// is no BN export for the SMC). The fixed message helper is FUN_10010830: it appends `n` bytes to the
// outgoing message and rewrites the size word to `used - 6`; the byte COUNT is passed in a register the
// decompiler dropped, so a field's width is taken from its C type at the call site (a `ushort*` id = 2 bytes,
// the explicit single-byte writes = 1). Where the type does not fix the width the field is unconfirmed.
//
//   faculty_poll_loop  FUN_10011500   0x7005 [u16 node id]   per eligible node
//   perf_poll_loop     FUN_10011546   0x7009 [u16 machine node id]   per eligible machine
//   plugin_init        FUN_10013160   one 0x7012 (empty body); SetTimer(id 0x101, 5000 ms)
//   launch_button      FUN_100067e0 / FUN_10007dd0   0x7006 [u16 node id]; 10000 ms watchdog
//   shutdown_button    FUN_10007f70     0x7007 [u16 id] (10000 ms) | 0x7308 [u16 id] (60000 ms)
//   service_type       FUN_10008900, menu 0xf/0x10/0x11   0x7011 [u16 shard id][u8 type]
//   shard_config       case 7           0x7010 [u16 shard id][u8 0][u16 len][name]  (name <= 16 bytes)
//                      case 8           0x7010 [u16 shard id][u8 1][value ...]   <- value is a u16
//
// NOTE (census discrepancy, recorded not hidden): the census text for smc.console.shard_config_dialog says
// "0 = max-user, 1 = name". The decompile says the opposite: menu case 7 performs the "max shard name is 16
// byte" length check and writes mode 0 followed by a [u16 len][chars] string (FUN_10010a00), while
// case 8 writes mode 1 and a numeric field. This header follows the decompile.
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace silkroad::smc::server_control {

constexpr uint16_t kSmcOpFacultyPoll         = 0x7005;
constexpr uint16_t kSmcOpLaunch              = 0x7006;
constexpr uint16_t kSmcOpShutdown            = 0x7007;
constexpr uint16_t kSmcOpPerfPoll            = 0x7009;
constexpr uint16_t kSmcOpShardConfig         = 0x7010;
constexpr uint16_t kSmcOpServiceType         = 0x7011;
constexpr uint16_t kSmcOpShardServiceList    = 0x7012;
constexpr uint16_t kSmcOpForcedShutdown      = 0x7308;

constexpr uint32_t kSmcLaunchWatchdogMs         = 10000;   // FUN_100078e0(id, 10000)
constexpr uint32_t kSmcShutdownWatchdogMs       = 10000;
constexpr uint32_t kSmcForcedShutdownWatchdogMs = 60000;
constexpr uint32_t kSmcServiceWatchdogMs        = 1000;    // start / stop service, per node (docs/plugins/ServerControl.md)
constexpr uint32_t kSmcPluginTimerMs            = 5000;    // SetTimer(hwnd, 0x101, 5000)
constexpr uint32_t kSmcPluginTimerId            = 0x101;
constexpr size_t   kSmcMaxShardNameBytes        = 16;      // "max shard name is 16 byte"

// A module's state as the console caches it (record +0x10). 0 = blind/unknown, 8 = offline-ish, 4 = operating,
// 5 = service running. The faculty/perf sweeps only probe 4 and 5.
constexpr int kSmcStateBlind   = 0;
constexpr int kSmcStateOperating = 4;
constexpr int kSmcStateRunning = 5;
constexpr int kSmcStateOffline = 8;

enum class SmcModuleKind { Other, GlobalManager, Certification, MachineManager };

struct SmcNode {
    uint16_t id = 0;                 // record[0]
    int state = 0;                   // record +0x10
    SmcModuleKind kind = SmcModuleKind::Other;   // record +0x14 compared with the "GlobalManager"/
                                                 // "Certification"/"MachineManager" name pointers
    uint16_t certifier_id = 0;       // record +0x0c (ushort[6]): the certifier module id
    uint16_t machine_id = 0;         // *(record +0x18 -> +0x45): the machine the server is installed on
    uint16_t pending_probes = 0;     // the per-node counter at the cached slot +4
    uint16_t shard_id = 0;           // 0 for a process that serves no single shard
    bool gateway = false;            // the program is GatewayServer
};

// ---- frame builders -----------------------------------------------------------------------------------------
silkroad::net::Packet BuildFacultyPoll(uint16_t node_id);                 // 0x7005 [u16]
silkroad::net::Packet BuildPerfPoll(uint16_t machine_node_id);            // 0x7009 [u16]
silkroad::net::Packet BuildShardServiceListRequest();                     // 0x7012 (empty)
silkroad::net::Packet BuildLaunchRequest(uint16_t node_id);               // 0x7006 [u16]
silkroad::net::Packet BuildShutdownRequest(uint16_t node_id, bool forced);   // 0x7007 | 0x7308, [u16]
silkroad::net::Packet BuildServiceTypeChange(uint16_t shard_id, uint8_t service_type);   // 0x7011 [u16][u8]
// 0x7010 mode 0 (rename). nullopt when the name is empty-safe but over kSmcMaxShardNameBytes (the console
// shows "max shard name is 16 byte" and sends nothing).
std::optional<silkroad::net::Packet> BuildShardNameChange(uint16_t shard_id, const std::string& name);

// ---- sweeps (timer-driven) --------------------------------------------------------------------------------
// FUN_10011500: for every module that is NOT GlobalManager / Certification / MachineManager (these three are
// skipped by NAME -- so a GlobalManager never sees a 0x7005 for itself or for MachineManager): if its state is 4 or
// 5 increment its pending-probe counter and emit 0x7005; otherwise reset the counter to 0 and emit nothing.
std::vector<silkroad::net::Packet> FacultySweep(std::vector<SmcNode>& nodes);
// FUN_10011546: for every machine whose module record is in state 4 or 5, emit 0x7009 with that record's id.
std::vector<silkroad::net::Packet> PerfSweep(const std::vector<SmcNode>& machines);

// What the plugin sends at load: exactly one 0x7012 (and arms the 5000 ms / id 0x101 window timer).
std::vector<silkroad::net::Packet> PluginInitFrames();

// ---- operator-command gating ---------------------------------------------------------------------------
// The console refuses a command locally, logging one of these strings, before any frame leaves.
enum class SmcRefusal {
    None,
    NotOffline,                  // "server is not offline : %d:%s"          (launch)
    AlreadyOffline,              // "server is already offline : %d:%s"       (shutdown)
    CertifierNotOnline,          // "launch server failed : %d:%s - certifier is not online"
    IllegalMachine,              // "... server installed in illegal machine"
    MachineManagerOffline,       // "... machine manager is offline"
    ControlLocked,               // "... control locked"                     (launch / shutdown)
    IllegalServerModule,         // "illegal server module : %d:%s"          (shutdown of GM/Cert/MM)
    ServiceNotSent,              // no text: start / stop service passes this node by without a message
    StartControlLocked,          // "start service failed : %d:%s - control locked"
    StopControlLocked,           // "stop service failed : %d:%s - control locked"
};
const char* SmcRefusalText(SmcRefusal r);

// Pending-command watchdog map (FUN_100078e0 arms {GetTickCount, timeout}; FUN_100077e0 = "is this node
// locked" == "an entry exists"). The window is the retail one; Release is called when the module answers.
class SmcCommandWatchdogs {
public:
    void Arm(uint16_t node_id, uint32_t timeout_ms, uint32_t now_ms);
    bool IsLocked(uint16_t node_id) const;
    bool Any() const;                       // some node still has a window open
    void Release(uint16_t node_id);
    // Removes and returns the node ids whose window elapsed.
    std::vector<uint16_t> Expire(uint32_t now_ms);
private:
    struct W { uint32_t start; uint32_t timeout; };
    std::map<uint16_t, W> w_;
};

// Resolves a module id to its cached record (nullptr = unknown).
const SmcNode* SmcFindNode(const std::vector<SmcNode>& all, uint16_t id);

// FUN_10007dd0 (launch): offline (0 or 8) required; the certifier must be known and not offline; the machine
// must exist and its MachineManager be in state 5; the node must not be control-locked. On success arms the
// 10000 ms watchdog and returns the 0x7006 frame in `out`.
SmcRefusal PrepareLaunch(const SmcNode& node, const std::vector<SmcNode>& all, SmcCommandWatchdogs& wd,
                         uint32_t now_ms, silkroad::net::Packet& out);
// FUN_10007f70 (shutdown): not already offline; not a GM/Certification/MachineManager module; same certifier /
// machine / lock checks as launch; arms 10000 ms (normal, 0x7007) or 60000 ms (forced, 0x7308).
SmcRefusal PrepareShutdown(const SmcNode& node, const std::vector<SmcNode>& all, SmcCommandWatchdogs& wd,
                           uint32_t now_ms, bool forced, silkroad::net::Packet& out);
// FUN_10008940 (start / stop service): a node of a shard must be in state 4; a node of no shard must be in state 4 and be
// a GatewayServer; a Certification or MachineManager is never sent. Then the node must not be control-locked. On success
// arms the 1000 ms per-node watchdog and returns the 0x7008 frame. The console's machine boxes hold no server processes
// and have no start / stop entry, so there is no case that sends without the state test.
SmcRefusal PrepareServiceStartStop(const SmcNode& node, SmcCommandWatchdogs& wd, uint32_t now_ms, bool start,
                                   silkroad::net::Packet& out);

}  // namespace silkroad::smc::server_control

// =====================================================================================================================
// the rest of ServerControl.dll: every request builder and every answer parser, plus the
// "server-control" CLI verbs. The part above covers polling, launch and shutdown; this part adds the other messages. Layouts and evidence: docs/plugins/ServerControl.md (export ServerControl.dll).
//
// Wire facts every function below relies on (ServerControl.dll):
//  * The append helper FUN_10010830 copies a register-held byte count, so a field's width is the C type at the
//    call site (Win32: int/uint/long = 4, ushort = 2, byte = 1). FUN_10010a00 appends a [u16 len][bytes] string.
//  * The read helpers come in pairs chosen by `*(int *)(msg + 0x1048)` (e.g.): the FORWARD helper
//    (FUN_10012ac0 u8 / FUN_10012b80 u16 / FUN_10012dd0 u32) runs when it is NON-zero, the backward "pop" helper when it
//    is zero. FUN_10013170, the string reader, only has the non-zero branch. A received frame is read forward,
//    so wire order == read order.
//  * Nothing in this DLL builds a 0x600d multi-part message: every send is one plain frame (no "0x600d" in the export).
//  * Only 0x4014 leaves through the relay entry (vtable +0x14), i.e. the 0x7203 envelope
//    {u16 body id, u16 inner opcode, payload}; that envelope is NOT part of any body below (Link::SendToShard adds it).
// =====================================================================================================================
namespace silkroad::smc {
namespace server_control {

// ---- requests the console sends -------------------------------------------------------------------------------
constexpr uint16_t kOpFacultyPoll       = 0x7005;   // ServerControl.dll
constexpr uint16_t kOpLaunch            = 0x7006;
constexpr uint16_t kOpShutdown          = 0x7007;
constexpr uint16_t kOpServiceStartStop  = 0x7008;
constexpr uint16_t kOpPerfPoll          = 0x7009;
constexpr uint16_t kOpShardData         = 0x7010;   // (name) / (max user)
constexpr uint16_t kOpServiceType       = 0x7011;
constexpr uint16_t kOpShardServiceList  = 0x7012;
constexpr uint16_t kOpRefreshArticle    = 0x7202;
constexpr uint16_t kOpRefreshFranchise  = 0x7205;
constexpr uint16_t kOpForcedShutdown    = 0x7308;
constexpr uint16_t kOpSuspectUser       = 0x4014;   // (relayed)

// ---- answers / pushes the console registers (slot = (tableByteOffset - 0x24c) / 4) ------------------
constexpr uint16_t kOpTopologyPush      = 0x2005;   // -> FUN_10011640
constexpr uint16_t kOpFacultyAnswer     = 0xB005;   // -> &LAB_10011380 (undecompiled)
constexpr uint16_t kOpLaunchAnswer      = 0xB006;   // -> &LAB_10011660 (undecompiled)
constexpr uint16_t kOpShutdownAnswer    = 0xB007;   // -> &LAB_100117c0 (undecompiled)
constexpr uint16_t kOpServiceAnswer     = 0xB008;   // -> FUN_10011a80
constexpr uint16_t kOpPerfAnswer        = 0xB009;   // -> &LAB_10011bf0 (undecompiled)
constexpr uint16_t kOpShardDataAnswer   = 0xB010;   // -> FUN_10011f60
constexpr uint16_t kOpServiceTypeAnswer = 0xB011;   // -> &LAB_100123f0 (undecompiled)
constexpr uint16_t kOpShardServiceListAnswer = 0xB012;   // -> FUN_10012170
constexpr uint16_t kOpArticleAnswer     = 0xB202;   // -> &LAB_10011e30 (undecompiled)
constexpr uint16_t kOpFranchiseAnswer   = 0xB205;   // -> FUN_10011ee0
constexpr uint16_t kOpForcedShutdownAnswer = 0xB308;   // -> &LAB_10011920 (undecompiled)
constexpr uint16_t kOpSuspectUserAnswer = 0x8014;   // -> FUN_100124d0

// 0xB010 / 0xB012 / 0xB205 results: 2 is the failure the handler logs; 0xB205 success is 1.
constexpr uint8_t kResultFailure = 2;
constexpr uint8_t kResultSuccess = 1;

// 0x7008 operation byte: 1 = start, 2 = stop.
constexpr uint8_t kServiceStart = 1;
constexpr uint8_t kServiceStop  = 2;

// 0x7010 mode byte: 0 = rename (a string follows), 1 = max user (a number follows).
constexpr uint8_t kShardModeName    = 0;
constexpr uint8_t kShardModeMaxUser = 1;

// 0x7011 service type byte: 0 operating, 1 examine, 2 hidden. The console's menu entries send these literals
// (ServerControl.dll FUN_100067b0 area, menu ids 0x10 / 0x11 / 0x12), and the GlobalManager stores the byte as is.
constexpr uint8_t kTypeOperating = 0;
constexpr uint8_t kTypeExamine   = 1;
constexpr uint8_t kTypeHidden    = 2;

// 0x4014 command (the first u32): 0 = register, 1 = unregister, 2 = show the registered list (no list follows).
// ServerControl.dll FUN_10008f40 sends the list for every command but 2; the ShardManager handler runs the
// register / unregister branch for 0 and 1 and lists the users for 2; FUN_100124d0 names 0 / 1 / 2 "Register" /
// "Unregister" / "Show Registered".
constexpr uint32_t kSuspectRegister   = 0;
constexpr uint32_t kSuspectUnregister = 1;
constexpr uint32_t kSuspectShow       = 2;
// A plain frame carries at most this many body bytes (the retail GM's chunk size, console-session.md d3; the console's
// own alloc size is not in this export -- unconfirmed), so a longer JID list is refused instead of cut.
constexpr size_t kMaxFrameBody = 4090;


// 0x7008: [u8 operation (1 start / 2 stop)][u16 node id] (ServerControl.dll FUN_10008940).
silkroad::net::Packet BuildServiceStartStop(bool start, uint16_t node_id);
// 0x7010 mode 1: [u16 shard id][u8 1][u16 value]. The value is a u16 (ServerControl.dll 0x10006fd9, the third
// append has width 2; the GlobalManager reads it with its u16 reader).
silkroad::net::Packet BuildShardMaxUser(uint16_t shard_id, uint16_t max_user);
// 0x7202 / 0x7205: empty bodies (alloc immediately followed by send).
silkroad::net::Packet BuildRefreshArticle();
silkroad::net::Packet BuildRefreshFranchiseIp();
// 0x4014 (relayed): [u32 command]; when command != 2 also [u32 count][u32 jid]*count. Opcode 0 (an empty
// packet) when the body would exceed kMaxFrameBody. A `show` ignores the list.
silkroad::net::Packet BuildSuspectUserRequest(uint32_t command, const std::vector<uint32_t> &jids);

// ---- answers --------------------------------------------------------------------------------------------------
// The answers kept as bytes: the console's handler for them only reports the first byte (1 = done, 2 = failed) and
// the ids, or (0x2005) ignores the body, so the body is kept verbatim and never rejected. The layouts are in
// docs/plugins/ServerControl.md.
struct RawAnswer {
    std::vector<uint8_t> body;
};
bool ParseTopologyPush(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);          // 0x2005
bool ParseFacultyAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);          // 0xB005
bool ParseLaunchAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);           // 0xB006
bool ParseShutdownAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);         // 0xB007
bool ParsePerfAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);             // 0xB009
bool ParseServiceTypeAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);      // 0xB011
bool ParseForcedShutdownAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);   // 0xB308

// 0xB202: [u16 module node id][u8 result], result 1 = "article refreshed", anything else "article refresh failed"
// (ServerControl.dll 0x10011e30). The GlobalManager writes {u16 id, 02} on failure.
struct ArticleAnswer {
    uint16_t node_id = 0;
    uint8_t result = 0;
    bool ok() const { return result == kResultSuccess; }
};
bool ParseArticleAnswer(const silkroad::net::Packet &pkt, ArticleAnswer &out, std::string &why);          // 0xB202

// 0xB008: [u8 result][u8 reason][u8 operation][u16 node id] (ServerControl.dll FUN_10011a80). result 1 = success
// ("operate [START_SERVICE | STOP_SERVICE] success", the name picked by `operation`); anything else is a failure whose
// `reason` indexes the console's table: 0 "invalid server id", 1 "relaymsg failed", 2 "invalid server".
// The GlobalManager writes {02, 02, op, id} for an unknown node and {02, 01, op, id} when the relay fails.
struct ServiceAnswer {
    uint8_t first = 0;    // result
    uint8_t second = 0;   // reason (failure only)
    uint8_t third = 0;    // operation (1 start / 2 stop)
    uint16_t node_id = 0;
};
bool ParseServiceAnswer(const silkroad::net::Packet &pkt, ServiceAnswer &out, std::string &why);

// The parts of the "kept raw" answers a console needs to run its timers and locks.
// 0xB005: [u8 result][u16 node id] and, when result == 1, [u32 round trip in ms].
struct FacultyReply {
    uint8_t result = 0;
    uint16_t node_id = 0;
    bool has_round_trip = false;
    uint32_t round_trip_ms = 0;
    bool ok() const { return result == kResultSuccess; }
};
bool DecodeFacultyAnswer(const silkroad::net::Packet &pkt, FacultyReply &out, std::string &why);
// 0xB009: [u8 result]; 2 -> [u8 reason][u16 machine node id]; otherwise [u16 machine node id] and eight u32 counters.
struct PerfReply {
    uint8_t result = 0;
    uint8_t reason = 0;      // result == 2 only
    uint16_t machine_id = 0;
    bool ok() const { return result != kResultFailure; }
};
bool DecodePerfAnswer(const silkroad::net::Packet &pkt, PerfReply &out, std::string &why);
// 0xB006 / 0xB007 / 0xB308: [u8 result]; 1 -> [u16 node id]; otherwise [u8 reason][u16 node id]. `want` is the opcode
// the caller expects, so one decoder serves all three.
struct CommandReply {
    uint8_t result = 0;
    uint8_t reason = 0;      // result != 1 only
    uint16_t node_id = 0;
    bool ok() const { return result == kResultSuccess; }
};
bool DecodeCommandAnswer(const silkroad::net::Packet &pkt, uint16_t want, CommandReply &out, std::string &why);
// 0x2005 kind 1: the module state changes of a topology push, in wire order. false when the body is cut short.
struct TopologyState {
    uint16_t module_id = 0;
    uint32_t state = 0;
};
bool DecodeTopologyStates(const silkroad::net::Packet &pkt, std::vector<TopologyState> &out, std::string &why);

// The console's texts for the answers above (ServerControl.dll tables; docs/plugins/ServerControl.md). A reason outside the
// table gives "unknown reason".
const char *LaunchFailureReason(uint8_t reason);      // 0xB006: 1 .. 4
const char *ShutdownFailureReason(uint8_t reason);    // 0xB007: 0 .. 4 (0xB308 has its own table, not in the export)
const char *ServiceFailureReason(uint8_t reason);     // 0xB008: 0 .. 2
const char *ServiceOperationText(uint8_t operation);  // 1 "START_SERVICE", 2 "STOP_SERVICE", else "abnormal condition"

// 0xB010: [u8 result]; result == 2 -> nothing else is read. Otherwise [u16 shard id][u8 mode], then (only
// when the console knows the shard, which a parser cannot know) mode == 0 -> a string [u16 len][bytes], else [u16 max user].
// A missing or short value parses with has_value == false (retail reads it only for a shard it knows).
struct ShardDataAnswer {
    uint8_t result = 0;
    uint16_t shard_id = 0;
    uint8_t mode = 0;
    bool has_value = false;
    std::string name;        // mode == 0
    uint16_t max_user = 0;   // mode != 0
    bool failed() const { return result == kResultFailure; }
};
bool ParseShardDataAnswer(const silkroad::net::Packet &pkt, ShardDataAnswer &out, std::string &why);

// 0xB012: [u8 result]; 2 -> nothing else. Otherwise [u8 more] and, while `more` is non-zero,
// [u16 shard id][u8 service type][u8 more] -- the entry's last byte is the loop flag (it is read into the variable the
// `while` tests); there is no separate "state" byte.
struct ShardServiceEntry {
    uint16_t shard_id = 0;
    uint8_t service_type = 0;
};
struct ShardServiceList {
    uint8_t result = 0;
    std::vector<ShardServiceEntry> entries;
    bool failed() const { return result == kResultFailure; }
};
bool ParseShardServiceList(const silkroad::net::Packet &pkt, ShardServiceList &out, std::string &why);

// 0xB205: [u8 result]; result == 1 -> [u32 count] (FUN_10012dd0 is the 4-byte helper); else nothing.
// Unconfirmed: what the count counts (the GlobalManager sends the number of refreshed rows).
struct FranchiseAnswer {
    uint8_t result = 0;
    uint32_t count = 0;   // meaningful when result == 1
    bool ok() const { return result == kResultSuccess; }
};
bool ParseFranchiseAnswer(const silkroad::net::Packet &pkt, FranchiseAnswer &out, std::string &why);

// 0x8014: [u32 result][u16 shard id][u32 command][u32 count], then (unless result == 2, the failure the handler
// logs) `count` x [u32 jid] (ServerControl.dll FUN_100124d0; the ShardManager writes it). The handler tests the FIRST
// u32 against 2 (1 = done, 2 = failed); the third u32 echoes the command of the request (0 register, 1 unregister,
// 2 show) and picks the text "Register" / "Unregister" / "Show Registered".
struct SuspectUserAnswer {
    uint32_t result = 0;
    uint16_t shard_id = 0;
    uint32_t command = 0;
    uint32_t count = 0;
    std::vector<uint32_t> jids;
    bool truncated = false;   // fewer jids than `count` were present (retail skips the rest when it lacks the shard)
    bool failed() const { return result == 2; }
};
bool ParseSuspectUserAnswer(const silkroad::net::Packet &pkt, SuspectUserAnswer &out, std::string &why);

}  // namespace server_control
}  // namespace silkroad::smc
