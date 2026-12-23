#include "silkroad/smc/plugins/server_control.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc::server_control {

namespace {
void Put16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
}
silkroad::net::Packet Make(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}
bool IsOffline(int state) { return state == kSmcStateBlind || state == kSmcStateOffline; }
bool IsProbeable(int state) { return state == kSmcStateOperating || state == kSmcStateRunning; }

}  // namespace

silkroad::net::Packet BuildFacultyPoll(uint16_t node_id) { std::vector<uint8_t> b; Put16(b, node_id); return Make(kSmcOpFacultyPoll, b); }
silkroad::net::Packet BuildPerfPoll(uint16_t machine_node_id) { std::vector<uint8_t> b; Put16(b, machine_node_id); return Make(kSmcOpPerfPoll, b); }
silkroad::net::Packet BuildShardServiceListRequest() { return Make(kSmcOpShardServiceList, {}); }
silkroad::net::Packet BuildLaunchRequest(uint16_t node_id) { std::vector<uint8_t> b; Put16(b, node_id); return Make(kSmcOpLaunch, b); }
silkroad::net::Packet BuildShutdownRequest(uint16_t node_id, bool forced) {
    std::vector<uint8_t> b; Put16(b, node_id);
    return Make(forced ? kSmcOpForcedShutdown : kSmcOpShutdown, b);
}
silkroad::net::Packet BuildServiceTypeChange(uint16_t shard_id, uint8_t service_type) {
    std::vector<uint8_t> b; Put16(b, shard_id); b.push_back(service_type);
    return Make(kSmcOpServiceType, b);
}
std::optional<silkroad::net::Packet> BuildShardNameChange(uint16_t shard_id, const std::string& name) {
    if (name.size() > kSmcMaxShardNameBytes) return std::nullopt;
    std::vector<uint8_t> b;
    Put16(b, shard_id);
    b.push_back(0x00);                                     // mode 0 = rename (menu case 7)
    Put16(b, static_cast<uint16_t>(name.size()));          // FUN_10010a00: [u16 len][chars]
    b.insert(b.end(), name.begin(), name.end());
    return Make(kSmcOpShardConfig, b);
}

std::vector<silkroad::net::Packet> FacultySweep(std::vector<SmcNode>& nodes) {
    std::vector<silkroad::net::Packet> out;
    for (SmcNode& n : nodes) {
        if (n.kind != SmcModuleKind::Other) continue;       // skipped by name: GM / Certification / MM
        if (IsProbeable(n.state)) {
            ++n.pending_probes;
            out.push_back(BuildFacultyPoll(n.id));
        } else {
            n.pending_probes = 0;
        }
    }
    return out;
}

std::vector<silkroad::net::Packet> PerfSweep(const std::vector<SmcNode>& machines) {
    std::vector<silkroad::net::Packet> out;
    for (const SmcNode& m : machines) {
        if (IsProbeable(m.state)) out.push_back(BuildPerfPoll(m.id));
    }
    return out;
}

std::vector<silkroad::net::Packet> PluginInitFrames() { return {BuildShardServiceListRequest()}; }

const char* SmcRefusalText(SmcRefusal r) {
    switch (r) {
        case SmcRefusal::None: return "";
        case SmcRefusal::NotOffline: return "server is not offline : ^3%d:^4%s";
        case SmcRefusal::AlreadyOffline: return "server is already offline : ^3%d:^4%s";
        case SmcRefusal::CertifierNotOnline: return "launch server failed : ^3%d:^4%s ^2certifier is not online";
        case SmcRefusal::IllegalMachine:
            return "launch server failed : ^3%d:^4%s ^0- ^2server installed in illegal machine";
        case SmcRefusal::MachineManagerOffline:
            return "launch server failed : ^3%d:^4%s ^0- ^2machine manager is offline";
        case SmcRefusal::ControlLocked: return "launch server failed : ^3%d:^4%s ^0- ^2control locked";
        case SmcRefusal::IllegalServerModule: return "illegal server module : ^3%d:^4%s";
        case SmcRefusal::ServiceNotSent: return "";
        case SmcRefusal::StartControlLocked: return "start service failed : ^3%d:^4%s ^0- ^2control locked";
        case SmcRefusal::StopControlLocked: return "stop service failed : ^3%d:^4%s ^0- ^2control locked";
    }
    return "";
}

void SmcCommandWatchdogs::Arm(uint16_t node_id, uint32_t timeout_ms, uint32_t now_ms) {
    w_[node_id] = W{now_ms, timeout_ms};
}
bool SmcCommandWatchdogs::IsLocked(uint16_t node_id) const { return w_.find(node_id) != w_.end(); }
bool SmcCommandWatchdogs::Any() const { return !w_.empty(); }
void SmcCommandWatchdogs::Release(uint16_t node_id) { w_.erase(node_id); }
std::vector<uint16_t> SmcCommandWatchdogs::Expire(uint32_t now_ms) {
    std::vector<uint16_t> done;
    for (auto it = w_.begin(); it != w_.end();) {
        if (static_cast<uint32_t>(now_ms - it->second.start) >= it->second.timeout) {
            done.push_back(it->first);
            it = w_.erase(it);
        } else {
            ++it;
        }
    }
    return done;
}

const SmcNode* SmcFindNode(const std::vector<SmcNode>& all, uint16_t id) {
    for (const SmcNode& n : all) if (n.id == id) return &n;
    return nullptr;
}

namespace {
// Shared tail of launch / shutdown: certifier -> machine -> MachineManager state -> lock.
SmcRefusal CheckRoute(const SmcNode& node, const std::vector<SmcNode>& all, const SmcCommandWatchdogs& wd) {
    const SmcNode* cert = SmcFindNode(all, node.certifier_id);
    if (cert == nullptr || IsOffline(cert->state)) return SmcRefusal::CertifierNotOnline;
    const SmcNode* machine = SmcFindNode(all, node.machine_id);
    if (machine == nullptr) return SmcRefusal::IllegalMachine;
    if (machine->state != kSmcStateRunning) return SmcRefusal::MachineManagerOffline;
    if (wd.IsLocked(node.id)) return SmcRefusal::ControlLocked;
    return SmcRefusal::None;
}

}  // namespace

SmcRefusal PrepareLaunch(const SmcNode& node, const std::vector<SmcNode>& all, SmcCommandWatchdogs& wd,
                         uint32_t now_ms, silkroad::net::Packet& out) {
    if (!IsOffline(node.state)) return SmcRefusal::NotOffline;
    const SmcRefusal r = CheckRoute(node, all, wd);
    if (r != SmcRefusal::None) return r;
    wd.Arm(node.id, kSmcLaunchWatchdogMs, now_ms);
    out = BuildLaunchRequest(node.id);
    return SmcRefusal::None;
}

SmcRefusal PrepareShutdown(const SmcNode& node, const std::vector<SmcNode>& all, SmcCommandWatchdogs& wd,
                           uint32_t now_ms, bool forced, silkroad::net::Packet& out) {
    if (IsOffline(node.state)) return SmcRefusal::AlreadyOffline;
    if (node.kind != SmcModuleKind::Other) return SmcRefusal::IllegalServerModule;
    const SmcRefusal r = CheckRoute(node, all, wd);
    if (r != SmcRefusal::None) return r;
    wd.Arm(node.id, forced ? kSmcForcedShutdownWatchdogMs : kSmcShutdownWatchdogMs, now_ms);
    out = BuildShutdownRequest(node.id, forced);
    return SmcRefusal::None;
}

SmcRefusal PrepareServiceStartStop(const SmcNode& node, SmcCommandWatchdogs& wd, uint32_t now_ms, bool start,
                                   silkroad::net::Packet& out) {
    if (node.kind == SmcModuleKind::Certification || node.kind == SmcModuleKind::MachineManager ||
        node.state != 4 || (node.shard_id == 0 && !node.gateway)) {
        return SmcRefusal::ServiceNotSent;
    }
    if (wd.IsLocked(node.id)) return start ? SmcRefusal::StartControlLocked : SmcRefusal::StopControlLocked;
    wd.Arm(node.id, kSmcServiceWatchdogMs, now_ms);
    out = BuildServiceStartStop(start, node.id);
    return SmcRefusal::None;
}

}  // namespace silkroad::smc::server_control

namespace silkroad::smc {

namespace server_control {

namespace {

void PutU8(std::vector<uint8_t> &b, uint8_t v) { b.push_back(v); }
void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}
void PutU32(std::vector<uint8_t> &b, uint32_t v) {
    for (int s = 0; s < 32; s += 8) b.push_back(static_cast<uint8_t>(v >> s));
}

silkroad::net::Packet MakeRequest(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

// A strict little-endian body reader: every take checks the bytes are still inside the body.
class Reader {
public:
    explicit Reader(const std::vector<uint8_t> &body) : body_(body) {}
    size_t remaining() const { return body_.size() - pos_; }
    bool U8(uint8_t &v) {
        if (remaining() < 1) return false;
        v = body_[pos_++];
        return true;
    }
    bool U16(uint16_t &v) {
        if (remaining() < 2) return false;
        v = static_cast<uint16_t>(body_[pos_] | (body_[pos_ + 1] << 8));
        pos_ += 2;
        return true;
    }
    bool U32(uint32_t &v) {
        if (remaining() < 4) return false;
        v = static_cast<uint32_t>(body_[pos_]) | (static_cast<uint32_t>(body_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(body_[pos_ + 2]) << 16) | (static_cast<uint32_t>(body_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    // FUN_10013170: [u16 len], then min(len, bytes left) characters -- retail clamps instead of failing.
    bool Str(std::string &v) {
        uint16_t len = 0;
        if (!U16(len)) return false;
        const size_t n = std::min<size_t>(len, remaining());
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + n);
        pos_ += n;
        return true;
    }

private:
    const std::vector<uint8_t> &body_;
    size_t pos_ = 0;
};

bool ExpectOpcode(const silkroad::net::Packet &pkt, uint16_t want, std::string &why) {
    if (pkt.opcode == want) return true;
    why = "wrong opcode";
    return false;
}

bool ParseRaw(const silkroad::net::Packet &pkt, uint16_t want, RawAnswer &out, std::string &why) {
    if (!ExpectOpcode(pkt, want, why)) return false;
    out.body = pkt.body;
    return true;
}

}  // namespace

// ---- requests ----------------------------------------------------------------------------------------------

// ServerControl.dll FUN_10010830 -- opcode, then the byte (1 start / 2 stop) via FUN_10010830(auStack_5d),
// then the row's leading ushort (the node id) via FUN_10010830(puVar1). Two appends: [u8][u16].
silkroad::net::Packet BuildServiceStartStop(bool start, uint16_t node_id) {
    std::vector<uint8_t> b;
    PutU8(b, start ? kServiceStart : kServiceStop);
    PutU16(b, node_id);
    return MakeRequest(kOpServiceStartStop, std::move(b));
}

// ServerControl.dll FUN_10010830 -- shard (FUN_10010830(pvVar1)), mode byte 1 (auStack_101[0] = 1), then the value append.
silkroad::net::Packet BuildShardMaxUser(uint16_t shard_id, uint16_t max_user) {
    std::vector<uint8_t> b;
    PutU16(b, shard_id);
    PutU8(b, kShardModeMaxUser);
    PutU16(b, max_user);   // the third append is 2 bytes wide (ServerControl.dll 0x10006fd9)
    return MakeRequest(kOpShardData, std::move(b));
}

// ServerControl.dll -- the menu case sets only the opcode; the alloc is followed directly by the send.
silkroad::net::Packet BuildRefreshArticle() { return MakeRequest(kOpRefreshArticle, {}); }
silkroad::net::Packet BuildRefreshFranchiseIp() { return MakeRequest(kOpRefreshFranchise, {}); }

// ServerControl.dll FUN_10010830 (FUN_10010830(&param_1), the command, a uint) and (the count, an int that holds
// `(end - begin) >> 2`, then one append of each int of the std::vector<int>). The `== 2` branch sends nothing
// more (it goes straight to the relay).
silkroad::net::Packet BuildSuspectUserRequest(uint32_t command, const std::vector<uint32_t> &jids) {
    std::vector<uint8_t> b;
    PutU32(b, command);
    if (command != kSuspectShow) {
        if (jids.size() > (kMaxFrameBody - 8) / 4) return silkroad::net::Packet{};
        PutU32(b, static_cast<uint32_t>(jids.size()));
        for (uint32_t jid : jids) PutU32(b, jid);
    }
    return MakeRequest(kOpSuspectUser, std::move(b));
}

// ---- answers -----------------------------------------------------------------------------------------------

bool ParseTopologyPush(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why) {   // -> FUN_10011640
    return ParseRaw(pkt, kOpTopologyPush, out, why);
}
bool ParseFacultyAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why) {
    return ParseRaw(pkt, kOpFacultyAnswer, out, why);
}
bool ParseLaunchAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why) {
    return ParseRaw(pkt, kOpLaunchAnswer, out, why);
}
bool ParseShutdownAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why) {
    return ParseRaw(pkt, kOpShutdownAnswer, out, why);
}
bool ParsePerfAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why) {
    return ParseRaw(pkt, kOpPerfAnswer, out, why);
}
bool ParseServiceTypeAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why) {
    return ParseRaw(pkt, kOpServiceTypeAnswer, out, why);
}
// ServerControl.dll 0x10011e30: u16 node id, then u8 result.
bool ParseArticleAnswer(const silkroad::net::Packet &pkt, ArticleAnswer &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpArticleAnswer, why)) return false;
    Reader r(pkt.body);
    ArticleAnswer a;
    if (!r.U16(a.node_id) || !r.U8(a.result)) {
        why = "truncated: 0xB202 needs u16,u8";
        return false;
    }
    out = a;
    return true;
}
bool ParseForcedShutdownAnswer(const silkroad::net::Packet &pkt, RawAnswer &out, std::string &why) {
    return ParseRaw(pkt, kOpForcedShutdownAnswer, out, why);
}

// ServerControl.dll FUN_10012ac0 -- four reads, each FUN_10012ac0 (u8) x3 then FUN_10012b80 (u16), all up front.
bool ParseServiceAnswer(const silkroad::net::Packet &pkt, ServiceAnswer &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpServiceAnswer, why)) return false;
    Reader r(pkt.body);
    ServiceAnswer a;
    if (!r.U8(a.first) || !r.U8(a.second) || !r.U8(a.third) || !r.U16(a.node_id)) {
        why = "truncated: 0xB008 needs u8,u8,u8,u16";
        return false;
    }
    out = a;
    return true;
}

const char *LaunchFailureReason(uint8_t reason) {
    switch (reason) {
    case 1: return "invalid module id";
    case 2: return "invalid path : create process failed";
    case 3: return "relaymsg failed";
    case 4: return "invalid server id";
    default: return "unknown reason";
    }
}

const char *ShutdownFailureReason(uint8_t reason) {
    switch (reason) {
    case 0: return "invalid server id";
    case 1: return "invalid module id";
    case 2: return "cannot find process";
    case 3: return "relaymsg failed";
    case 4: return "invalid server id";
    default: return "unknown reason";
    }
}

// The failure reasons of the console's table (ServerControl.dll 0x1005a38c).
const char *ServiceFailureReason(uint8_t reason) {
    switch (reason) {
    case 0: return "invalid server id";
    case 1: return "relaymsg failed";
    case 2: return "invalid server";
    default: return "unknown reason";
    }
}

const char *ServiceOperationText(uint8_t operation) {
    return operation == kServiceStart ? "START_SERVICE" : operation == kServiceStop ? "STOP_SERVICE" : "abnormal condition";
}

bool DecodeFacultyAnswer(const silkroad::net::Packet &pkt, FacultyReply &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpFacultyAnswer, why)) return false;
    Reader r(pkt.body);
    FacultyReply a;
    if (!r.U8(a.result) || !r.U16(a.node_id)) {
        why = "truncated: 0xB005 needs u8,u16";
        return false;
    }
    if (a.result == kResultSuccess) a.has_round_trip = r.U32(a.round_trip_ms);
    out = a;
    return true;
}

bool DecodePerfAnswer(const silkroad::net::Packet &pkt, PerfReply &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpPerfAnswer, why)) return false;
    Reader r(pkt.body);
    PerfReply a;
    if (!r.U8(a.result)) {
        why = "truncated: 0xB009 needs the result byte";
        return false;
    }
    if (a.result == kResultFailure && !r.U8(a.reason)) {
        why = "truncated: 0xB009 failure needs u8,u16";
        return false;
    }
    if (!r.U16(a.machine_id)) {
        why = "truncated: 0xB009 needs the machine node id";
        return false;
    }
    out = a;
    return true;
}

bool DecodeCommandAnswer(const silkroad::net::Packet &pkt, uint16_t want, CommandReply &out, std::string &why) {
    if (!ExpectOpcode(pkt, want, why)) return false;
    Reader r(pkt.body);
    CommandReply a;
    if (!r.U8(a.result)) {
        why = "truncated: the answer needs the result byte";
        return false;
    }
    if (a.result != kResultSuccess && !r.U8(a.reason)) {
        why = "truncated: a failed answer needs u8,u16";
        return false;
    }
    if (!r.U16(a.node_id)) {
        why = "truncated: the answer needs the node id";
        return false;
    }
    out = a;
    return true;
}

// FUN_10011640 / SMC.exe FUN_00407b60: [u8 kinds]; bit 0 -> [u8 skip][u8 marker], then while marker != 2
// { u16 module id, u32 state, u8 marker }; bit 1 (a list of [u32][u32] pairs) is not read here.
bool DecodeTopologyStates(const silkroad::net::Packet &pkt, std::vector<TopologyState> &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpTopologyPush, why)) return false;
    Reader r(pkt.body);
    uint8_t kinds = 0;
    if (!r.U8(kinds)) {
        why = "truncated: 0x2005 needs the kinds byte";
        return false;
    }
    std::vector<TopologyState> states;
    if (kinds & 1) {
        uint8_t skip = 0, marker = 0;
        if (!r.U8(skip) || !r.U8(marker)) {
            why = "truncated: 0x2005 module list header";
            return false;
        }
        while (marker != 2) {
            TopologyState s;
            if (!r.U16(s.module_id) || !r.U32(s.state) || !r.U8(marker)) {
                why = "truncated: 0x2005 module entry";
                return false;
            }
            states.push_back(s);
        }
    }
    out = std::move(states);
    return true;
}

// ServerControl.dll FUN_10011f60 (FUN_10011f60).
bool ParseShardDataAnswer(const silkroad::net::Packet &pkt, ShardDataAnswer &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpShardDataAnswer, why)) return false;
    Reader r(pkt.body);
    ShardDataAnswer a;
    if (!r.U8(a.result)) {
        why = "truncated: missing the result byte";
        return false;
    }
    if (a.result == kResultFailure) {   // the handler logs and reads nothing else
        out = a;
        return true;
    }
    if (!r.U16(a.shard_id) || !r.U8(a.mode)) {
        why = "truncated: missing the shard id / mode";
        return false;
    }
    // The value is read only when the console knows the shard, which a parser cannot tell, so a short
    // or missing value is has_value == false, not a failure.
    if (a.mode == kShardModeName) {
        a.has_value = r.Str(a.name);
    } else {
        a.has_value = r.U16(a.max_user);
    }
    out = a;
    return true;
}

// ServerControl.dll FUN_10012170 (FUN_10012170).
bool ParseShardServiceList(const silkroad::net::Packet &pkt, ShardServiceList &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpShardServiceListAnswer, why)) return false;
    Reader r(pkt.body);
    ShardServiceList a;
    if (!r.U8(a.result)) {
        why = "truncated: missing the result byte";
        return false;
    }
    if (a.result == kResultFailure) {
        out = a;
        return true;
    }
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated: missing the list continuation byte";
        return false;
    }
    while (more != 0) {
        ShardServiceEntry e;
        if (!r.U16(e.shard_id) || !r.U8(e.service_type) || !r.U8(more)) {
            why = "truncated: incomplete shard entry";
            return false;
        }
        a.entries.push_back(e);
    }
    out = std::move(a);
    return true;
}

// ServerControl.dll FUN_10011ee0 (FUN_10011ee0).
bool ParseFranchiseAnswer(const silkroad::net::Packet &pkt, FranchiseAnswer &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpFranchiseAnswer, why)) return false;
    Reader r(pkt.body);
    FranchiseAnswer a;
    if (!r.U8(a.result)) {
        why = "truncated: missing the result byte";
        return false;
    }
    if (a.result == kResultSuccess && !r.U32(a.count)) {
        why = "truncated: missing the u32 count";
        return false;
    }
    out = a;
    return true;
}

// ServerControl.dll FUN_100124d0 (FUN_100124d0).
bool ParseSuspectUserAnswer(const silkroad::net::Packet &pkt, SuspectUserAnswer &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpSuspectUserAnswer, why)) return false;
    Reader r(pkt.body);
    SuspectUserAnswer a;
    if (!r.U32(a.result) || !r.U16(a.shard_id) || !r.U32(a.command) || !r.U32(a.count)) {
        why = "truncated: 0x8014 needs u32,u16,u32,u32";
        return false;
    }
    if (!a.failed()) {   // the failure path logs and never walks the list
        // The list is walked only when the console knows the shard, so a short list keeps the whole u32s that fit and
        // is marked truncated instead of failing.
        for (uint32_t i = 0; i < a.count; ++i) {
            uint32_t jid = 0;
            if (!r.U32(jid)) {
                a.truncated = true;
                break;
            }
            a.jids.push_back(jid);
        }
    }
    out = std::move(a);
    return true;
}

}  // namespace server_control

}  // namespace silkroad::smc