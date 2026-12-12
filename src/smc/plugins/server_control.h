#pragma once
// the SMC console's (ServerControl.dll) CLIENT-to-GlobalManager side, as pure
// codec + policy. The GlobalManager end of these frames lives in smc_session.cpp (0x7005/0x7009/0x7012 are
// test harness, the Command product or a future SMC stand-in emits EXACTLY the bytes retail's console does.
//
// is no BN export for the SMC). The fixed message helper is FUN_10010830 (:12713): it appends `n` bytes to the
// outgoing message and rewrites the size word to `used - 6`; the byte COUNT is passed in a register the
// decompiler dropped, so a field's width is taken from its C type at the call site (a `ushort*` id = 2 bytes,
// the explicit single-byte writes = 1). Where the type does not fix the width the field is CAPTURE_GATED.
//
//   faculty_poll_loop  FUN_10011500 (:13255-13302)   0x7005 [u16 node id]   per eligible node
//   perf_poll_loop     FUN_10011546 (:13305-13322)   0x7009 [u16 machine node id]   per eligible machine
//   plugin_init        FUN_10013160 (:13150-13180)   one 0x7012 (empty body); SetTimer(id 0x101, 5000 ms)
//   launch_button      FUN_100067e0 / FUN_10007dd0 (:6775-6820)   0x7006 [u16 node id]; 10000 ms watchdog
//   shutdown_button    FUN_10007f70 (:6820-6890)     0x7007 [u16 id] (10000 ms) | 0x7308 [u16 id] (60000 ms)
//   service_type       FUN_10008900 (:7200-7232), menu 0xf/0x10/0x11 (:6228-6260)   0x7011 [u16 shard id][u8 type]
//   shard_config       case 7 (:6193-6207)           0x7010 [u16 shard id][u8 0][u16 len][name]  (name <= 16 bytes)
//                      case 8 (:6209-6226)           0x7010 [u16 shard id][u8 1][value ...]   <- value width CAPTURE_GATED
//
// NOTE (census discrepancy, recorded not hidden): the census text for smc.console.shard_config_dialog says
// "0 = max-user, 1 = name". The decompile says the opposite: menu case 7 performs the "max shard name is 16
// byte" length check and writes mode 0 followed by a [u16 len][chars] string (FUN_10010a00 :12770-12787), while
// case 8 writes mode 1 and a numeric field. This header follows the decompile.
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace glob {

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
    ControlLocked,               // "... control locked"
    IllegalServerModule,         // "illegal server module : %d:%s"          (shutdown of GM/Cert/MM)
};
const char* SmcRefusalText(SmcRefusal r);

// Pending-command watchdog map (FUN_100078e0 arms {GetTickCount, timeout}; FUN_100077e0 = "is this node
// locked" == "an entry exists"). The window is the retail one; Release is called when the module answers.
class SmcCommandWatchdogs {
public:
    void Arm(uint16_t node_id, uint32_t timeout_ms, uint32_t now_ms);
    bool IsLocked(uint16_t node_id) const;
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

}  // namespace glob

// =====================================================================================================================
// the rest of ServerControl.dll: every request builder and every answer parser, plus the
// "server-control" CLI verbs. The `glob::` codec above is the console half that was verified first (and that the
// tests, the Command product and the live harness already use); `smc::server_control` re-exports it and adds the
// messages it did not cover. Layouts and evidence: docs/plugins/ServerControl.md (export ServerControl.dll).
//
// Wire facts every function below relies on (ServerControl.dll):
//  * The append helper FUN_10010830 (:12712) copies a register-held byte count, so a field's width is the C type at the
//    call site (Win32: int/uint/long = 4, ushort = 2, byte = 1). FUN_10010a00 appends a [u16 len][bytes] string.
//  * The read helpers come in pairs chosen by `*(int *)(msg + 0x1048)` (e.g. :13346-:13375): the FORWARD helper
//    (FUN_10012ac0 u8 / FUN_10012b80 u16 / FUN_10012dd0 u32) runs when it is NON-zero, the backward "pop" helper when it
//    is zero. FUN_10013170 (:14230), the string reader, only has the non-zero branch. A received frame is read forward,
//    so wire order == read order.
//  * Nothing in this DLL builds a 0x600d multi-part message: every send is one plain frame (no "0x600d" in the export).
//  * Only 0x4014 leaves through the relay entry (vtable +0x14, :7597 / :7680), i.e. the 0x7203 envelope
//    {u16 body id, u16 inner opcode, payload}; that envelope is NOT part of any body below (Link::SendToShard adds it).
// =====================================================================================================================
namespace smc {
namespace server_control {

// ---- requests the console sends -------------------------------------------------------------------------------
constexpr uint16_t kOpFacultyPoll       = 0x7005;   // ServerControl.dll
constexpr uint16_t kOpLaunch            = 0x7006;   // :6798-6800
constexpr uint16_t kOpShutdown          = 0x7007;   // :6869-6874
constexpr uint16_t kOpServiceStartStop  = 0x7008;   // :7329-7338
constexpr uint16_t kOpPerfPoll          = 0x7009;   // :13313-13319
constexpr uint16_t kOpShardData         = 0x7010;   // :6196-6201 (name) / :6214-6219 (max user)
constexpr uint16_t kOpServiceType       = 0x7011;   // :6230-6254 / :7212
constexpr uint16_t kOpShardServiceList  = 0x7012;   // :13177-13178
constexpr uint16_t kOpRefreshArticle    = 0x7202;   // :5873-5883
constexpr uint16_t kOpRefreshFranchise  = 0x7205;   // :5879-5883
constexpr uint16_t kOpForcedShutdown    = 0x7308;   // :6870-6874
constexpr uint16_t kOpSuspectUser       = 0x4014;   // :7581-7680 (relayed)

// ---- answers / pushes the console registers (slot = (tableByteOffset - 0x24c) / 4, :13163-:13175) ------------------
constexpr uint16_t kOpTopologyPush      = 0x2005;   // :13164 -> FUN_10011640
constexpr uint16_t kOpFacultyAnswer     = 0xB005;   // :13163 -> &LAB_10011380 (undecompiled)
constexpr uint16_t kOpLaunchAnswer      = 0xB006;   // :13165 -> &LAB_10011660 (undecompiled)
constexpr uint16_t kOpShutdownAnswer    = 0xB007;   // :13166 -> &LAB_100117c0 (undecompiled)
constexpr uint16_t kOpServiceAnswer     = 0xB008;   // :13168 -> FUN_10011a80
constexpr uint16_t kOpPerfAnswer        = 0xB009;   // :13169 -> &LAB_10011bf0 (undecompiled)
constexpr uint16_t kOpShardDataAnswer   = 0xB010;   // :13172 -> FUN_10011f60
constexpr uint16_t kOpServiceTypeAnswer = 0xB011;   // :13174 -> &LAB_100123f0 (undecompiled)
constexpr uint16_t kOpShardServiceListAnswer = 0xB012;   // :13173 -> FUN_10012170
constexpr uint16_t kOpArticleAnswer     = 0xB202;   // :13170 -> &LAB_10011e30 (undecompiled)
constexpr uint16_t kOpFranchiseAnswer   = 0xB205;   // :13171 -> FUN_10011ee0
constexpr uint16_t kOpForcedShutdownAnswer = 0xB308;   // :13167 -> &LAB_10011920 (undecompiled)
constexpr uint16_t kOpSuspectUserAnswer = 0x8014;   // :13175 -> FUN_100124d0

// 0xB010 / 0xB012 / 0xB205 results: 2 is the failure the handler logs (:13452, :13544); 0xB205 success is 1 (:13407).
constexpr uint8_t kResultFailure = 2;
constexpr uint8_t kResultSuccess = 1;

// 0x7008 operation byte: 1 = start, 2 = stop (:7330-:7336).
constexpr uint8_t kServiceStart = 1;
constexpr uint8_t kServiceStop  = 2;

// 0x7010 mode byte: 0 = rename (a string follows), 1 = max user (a number follows).
constexpr uint8_t kShardModeName    = 0;
constexpr uint8_t kShardModeMaxUser = 1;

// 0x7011 service type byte: 0 operating, 1 hidden, 2 examine (:6231, :6241, :6251).
constexpr uint8_t kTypeOperating = 0;
constexpr uint8_t kTypeHidden    = 1;
constexpr uint8_t kTypeExamine   = 2;

// 0x4014 command (the first u32): 2 = show the registered list (:7584, no list follows); anything else sends a list.
// CAPTURE_GATED: 0 = register / 1 = unregister is inferred from the answer handler's strings (:13686-:13698) and the
// menu ids 0xd / 0xe (:5579-:5580); only the "== 2" test is a literal of the request builder.
constexpr uint32_t kSuspectRegister   = 0;
constexpr uint32_t kSuspectUnregister = 1;
constexpr uint32_t kSuspectShow       = 2;
// A plain frame carries at most this many body bytes (the retail GM's chunk size, console-session.md d3; the console's
// own alloc size is not in this export -- CAPTURE_GATED), so a longer JID list is refused instead of cut.
constexpr size_t kMaxFrameBody = 4090;

// Re-exports of the glob:: builders (their layouts are unchanged; see the top of this file for the evidence).
using glob::BuildFacultyPoll;              // 0x7005 [u16 node id]
using glob::BuildPerfPoll;                 // 0x7009 [u16 machine node id]
using glob::BuildShardServiceListRequest;  // 0x7012 (empty)
using glob::BuildLaunchRequest;            // 0x7006 [u16 node id]
using glob::BuildShutdownRequest;          // 0x7007 | 0x7308 (forced) [u16 node id]
using glob::BuildServiceTypeChange;        // 0x7011 [u16 shard id][u8 type]
using glob::BuildShardNameChange;          // 0x7010 [u16 shard id][u8 0][u16 len][name]

// 0x7008: [u8 operation (1 start / 2 stop)][u16 node id] (:7337 writes the byte, :7338 appends the ushort row id).
silkroad::net::Packet BuildServiceStartStop(bool start, uint16_t node_id);
// 0x7010 mode 1: [u16 shard id][u8 1][u16 value]. CAPTURE_GATED: the third append (:6218, `auStack_30`) has no visible
// width; u16 follows the answer's `maxUser: u16` (:13503) and the GlobalManager's reader.
silkroad::net::Packet BuildShardMaxUser(uint16_t shard_id, uint16_t max_user);
// 0x7202 / 0x7205: empty bodies (alloc immediately followed by send, :5882-:5883).
silkroad::net::Packet BuildRefreshArticle();
silkroad::net::Packet BuildRefreshFranchiseIp();
// 0x4014 (relayed): [u32 command]; when command != 2 also [u32 count][u32 jid]*count (:7583-:7640). Opcode 0 (an empty
// packet) when the body would exceed kMaxFrameBody. A `show` ignores the list.
silkroad::net::Packet BuildSuspectUserRequest(uint32_t command, const std::vector<uint32_t> &jids);

// ---- answers --------------------------------------------------------------------------------------------------
// The opaque ones: their handler is an undecompiled `&LAB_` (or, for 0x2005, hands the message to a function this export
// does not show as a parser), so the body is kept verbatim and never rejected. The GlobalManager's replies for them are
// documented in the server-side reader but that is the peer, not the console.
struct RawAnswer {
    std::vector<uint8_t> body;
};
bool ParseTopologyPush(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);          // 0x2005
bool ParseFacultyAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);          // 0xB005
bool ParseLaunchAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);           // 0xB006
bool ParseShutdownAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);         // 0xB007
bool ParsePerfAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);             // 0xB009
bool ParseServiceTypeAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);      // 0xB011
bool ParseArticleAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);          // 0xB202
bool ParseForcedShutdownAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why);   // 0xB308

// 0xB008 (:13342-:13375): u8, u8, u8, u16 read in that order, then the module is looked up by the u16 (:13376).
// CAPTURE_GATED: which byte is the success flag (the test reads a register, :13377). The GlobalManager builds
// {r0, r1, op, node} with r0 == 1 success (smc_session.cpp BuildSmcServiceResult), so `first` is shown as the result.
struct ServiceAnswer {
    uint8_t first = 0;
    uint8_t second = 0;
    uint8_t third = 0;
    uint16_t node_id = 0;
};
bool ParseServiceAnswer(const silkroad::net::Packet &pkt, ServiceAnswer &out, std::string &why);

// 0xB010 (:13423-:13503): [u8 result]; result == 2 -> nothing else is read. Otherwise [u16 shard id][u8 mode], then (only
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

// 0xB012 (:13513-:13604): [u8 result]; 2 -> nothing else. Otherwise [u8 more] and, while `more` is non-zero,
// [u16 shard id][u8 service type][u8 more] -- the entry's last byte is the loop flag (it is read into the variable the
// `while` tests, :13587-:13601); there is no separate "state" byte.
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

// 0xB205 (:13395-:13417): [u8 result]; result == 1 -> [u32 count] (FUN_10012dd0 is the 4-byte helper); else nothing.
// CAPTURE_GATED: what the count counts (the GlobalManager sends the number of refreshed rows).
struct FranchiseAnswer {
    uint8_t result = 0;
    uint32_t count = 0;   // meaningful when result == 1
    bool ok() const { return result == kResultSuccess; }
};
bool ParseFranchiseAnswer(const silkroad::net::Packet &pkt, FranchiseAnswer &out, std::string &why);

// 0x8014 (:13613-:13722): u32, u16, u32, u32 read in that order, then (unless the third u32 == 2, the failure the handler
// logs at :13676) `fourth` x [u32 jid]. CAPTURE_GATED: the role of `first` (read, never used before the shard lookup) and
// of the same u16 being compared with 0/1/2 for the Register/Unregister/Show text (:13676-:13695; possibly decompiler slot
// reuse), and of `fourth` as the loop count (it sits in the register `unaff_EBX`; the fourth read is the only candidate). The u16 is
// the shard id the console looks up (:13654-:13659); `status` is the value the handler tests against 2.
struct SuspectUserAnswer {
    uint32_t first = 0;
    uint16_t shard_id = 0;
    uint32_t status = 0;
    uint32_t count = 0;
    std::vector<uint32_t> jids;
    bool truncated = false;   // fewer jids than `count` were present (retail skips the rest when it lacks the shard)
    bool failed() const { return status == 2; }
};
bool ParseSuspectUserAnswer(const silkroad::net::Packet &pkt, SuspectUserAnswer &out, std::string &why);

}  // namespace server_control
}  // namespace smc
