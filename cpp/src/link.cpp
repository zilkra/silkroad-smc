#include "silkroad/smc/link.h"

#include "silkroad/net/net_log.h"
#include "silkroad/net/md5.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <vector>

namespace silkroad::smc {
namespace {

constexpr uint16_t kOpIdent = 0x2001;
constexpr uint16_t kOpKeepAlive = 0x2002;
constexpr uint16_t kOpHandshake = 0x5000;
constexpr uint16_t kOpHandshakeAck = 0x9000;
constexpr uint16_t kOpLogin = 0x7001;
constexpr uint16_t kOpShardRelay = 0x7203;
constexpr uint16_t kOpLoginResult = 0xb001;

constexpr int kFrameDeadlineMs = 10000;        // a started frame must finish within the 10 s answer window

constexpr uint16_t kLoginVersion = 0x18;       // the u32 after the three strings
constexpr size_t kMaxCredentialChars = 0x103;  // SMC.exe FUN_00421920: strcpy_s(..., 0x104, ...)
const char *const kConsoleName = "ServiceManager";
const char *const kManagerName = "GlobalManager";

uint64_t SteadyMs() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch()).count());
}

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PutStr(std::vector<uint8_t> &b, const std::string &s) {
    PutU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

// Retail compares the peer name with CompareStringA and NORM_IGNORECASE (SMC.exe FUN_00423960), so "globalmanager" is accepted.
bool NameIs(const std::string &name, const char *want) {
    const size_t n = std::strlen(want);
    if (name.size() != n) return false;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char a = static_cast<unsigned char>(name[i]);
        const unsigned char b = static_cast<unsigned char>(want[i]);
        const unsigned char la = (a >= 'A' && a <= 'Z') ? static_cast<unsigned char>(a + 32) : a;
        const unsigned char lb = (b >= 'A' && b <= 'Z') ? static_cast<unsigned char>(b + 32) : b;
        if (la != lb) return false;
    }
    return true;
}

LoginError MapRefusal(const std::vector<uint8_t> &body) {
    if (!body.empty() && body[0] == 0x01) return LoginError::None;
    if (body.size() == 1) return LoginError::Version;         // {02}: no version field
    if (body.size() >= 2) {
        switch (body[1]) {
            case 0x01: return LoginError::Version;            // version u32 != 0x18; not captured from retail
            case 0x03: return LoginError::DbError;
            case 0x04: return LoginError::AccessDenied;       // the account lacks the SMC_Login permission
            default:   return LoginError::BadCredentials;     // {02 02} invalid user info
        }
    }
    return LoginError::BadCredentials;
}

} // namespace

silkroad::net::Packet BuildKeepAlive() {
    silkroad::net::Packet p;
    p.opcode = kOpKeepAlive;
    return p;
}

silkroad::net::Packet BuildIdentRequest() {
    silkroad::net::Packet p;
    p.opcode = kOpIdent;
    PutStr(p.body, kConsoleName);
    p.body.push_back(0x00);
    return p;
}

// [u16 len][name][u8 flag] -> name; false when malformed.
bool ParseIdentName(const silkroad::net::Packet &packet, std::string &name) {
    const std::vector<uint8_t> &body = packet.body;
    if (packet.opcode != kOpIdent || body.size() < 2) return false;
    const size_t len = static_cast<size_t>(body[0]) | (static_cast<size_t>(body[1]) << 8);
    if (body.size() < 2 + len) return false;
    name.assign(body.begin() + 2, body.begin() + 2 + len);
    return true;
}

silkroad::net::Packet BuildLoginRequest(const std::string &user, const std::string &pass) {
    silkroad::net::Packet login;
    if (user.size() > kMaxCredentialChars || pass.size() > kMaxCredentialChars) return login;
    login.opcode = kOpLogin;
    PutStr(login.body, user);
    PutStr(login.body, silkroad::net::Md5Hex(pass));
    PutStr(login.body, silkroad::net::Md5Hex(std::string()));
    PutU16(login.body, kLoginVersion);
    PutU16(login.body, 0);
    return login;
}

LoginError ParseLoginResult(const silkroad::net::Packet &packet) {
    if (packet.opcode != kOpLoginResult) return LoginError::Transport;
    return MapRefusal(packet.body);
}

Link::Link(silkroad::net::ByteTransport &transport) : Link(transport, Options()) {}

Link::Link(silkroad::net::ByteTransport &transport, const Options &options)
    : transport_(transport), options_(options), clock_(SteadyMs) {
    last_send_ms_ = clock_();
}

bool Link::Send(const silkroad::net::Packet &packet) { return SendFrame(packet, true); }

bool Link::SendDirect(const silkroad::net::Packet &packet) { return SendFrame(packet, false); }

// `mark_idle`: refresh the keep-alive idle clock. Retail refreshes it only in its send wrapper FUN_00422fc0
// (plugin traffic) and after a keep-alive; the ident, 0x7001 and 0x7203 go straight to the net engine
// (SMC.exe FUN_00422fc0). docs/console-session.md a3.
bool Link::SendFrame(const silkroad::net::Packet &packet, bool mark_idle) {
    std::lock_guard<std::mutex> lock(send_mu_);
    if (!connected_) return false;
    if (packet.opcode == 0) return false;   // what a builder returns when it refuses its input
    const std::vector<uint8_t> frame = packet.Frame(secured_ ? &security_ : nullptr, false);
    if (frame.empty()) return false;   // body over Packet::kMaxBodySize
    if (!transport_.SendAll(frame.data(), static_cast<int>(frame.size()))) {
        connected_ = false;
        return false;
    }
    if (mark_idle) last_send_ms_ = clock_();
    return true;
}

bool Link::SendToShard(uint16_t shard_body_id, const silkroad::net::Packet &inner) {
    silkroad::net::Packet relay;
    if (inner.opcode == 0) return false;
    relay.opcode = kOpShardRelay;
    PutU16(relay.body, shard_body_id);
    PutU16(relay.body, inner.opcode);
    relay.body.insert(relay.body.end(), inner.body.begin(), inner.body.end());
    return SendFrame(relay, false);
}

void Link::On(uint16_t opcode, std::function<void(const silkroad::net::Packet &)> handler) {
    handlers_[opcode] = std::move(handler);
}

void Link::Off(uint16_t opcode) { handlers_.erase(opcode); }

// Read exactly `len` bytes, giving up at `deadline` (the transport's RecvAll alone would block forever on a
// peer that sent part of a frame and stalled). One byte per RecvAll after a readable wait: frames are small.
// The clock is read only when a wait comes back empty.
bool Link::RecvBounded(uint8_t *data, size_t len, uint64_t deadline) {
    for (size_t i = 0; i < len; ++i) {
        while (!transport_.WaitReadable(200)) {
            if (clock_() >= deadline) {
                timed_out_ = true;
                return false;
            }
        }
        if (!transport_.RecvAll(data + i, 1)) return false;
    }
    return true;
}

bool Link::RecvFrame(silkroad::net::Packet &out) {
    timed_out_ = false;
    const uint64_t deadline = clock_() + static_cast<uint64_t>(kFrameDeadlineMs);
    const bool ok = RecvFrameUntil(out, deadline);
    if (!ok && timed_out_) {   // a stalled peer: drop the link rather than hang
        connected_ = false;
        transport_.Close();
    }
    return ok;
}

bool Link::RecvFrameUntil(silkroad::net::Packet &out, uint64_t deadline) {
    uint8_t size_bytes[2];
    if (!RecvBounded(size_bytes, 2, deadline)) return false;
    const uint16_t raw = static_cast<uint16_t>(size_bytes[0] | (size_bytes[1] << 8));
    const size_t body = raw & 0x7fffu;
    std::vector<uint8_t> frame(size_bytes, size_bytes + 2);
    // Plain: opcode(2) count(1) crc(1) body. Flagged: the same 4 + body, zero-padded to 8 and Blowfish'd.
    size_t rest = 4 + body;
    if (raw & 0x8000u) rest = (rest + 7u) & ~static_cast<size_t>(7u);
    frame.resize(2 + rest);
    if (!RecvBounded(frame.data() + 2, rest, deadline)) return false;
    if (raw & 0x8000u) {
        if (!security_.encryption_ready()) return false;
        out = silkroad::net::Packet::ParseEncrypted(frame, security_);
        return out.opcode != 0;
    }
    out = silkroad::net::Packet::Parse(frame);
    return true;
}

Link::Step Link::StepOnce(int timeout_ms) {
    if (!connected_) return Step::Dead;
    if (!transport_.WaitReadable(timeout_ms)) return Step::Idle;
    silkroad::net::Packet packet;
    if (!RecvFrame(packet)) {
        connected_ = false;
        return Step::Dead;
    }
    Route(packet);
    return Step::Got;
}

void Link::Route(const silkroad::net::Packet &packet) {
    if (packet.opcode == silkroad::net::Multipart::kOpcode) {
        const size_t discarded_before = multipart_.discarded();
        const bool accepted = multipart_.Feed(packet);
        if (!accepted) {
            ++multipart_drops_;
            silkroad::net::NetLog(silkroad::net::NetLogLevel::Warn, "smc: dropped malformed/unexpected 0x600D frame (%u body bytes)",
                     static_cast<unsigned>(packet.body.size()));
        }
        if (multipart_.discarded() != discarded_before) {
            multipart_drops_ += multipart_.discarded() - discarded_before;
            silkroad::net::NetLog(silkroad::net::NetLogLevel::Warn, "smc: discarded a half-built massive message");
        }
        if (accepted && multipart_.Complete()) {
            Deliver(multipart_.Take());
        }
        return;
    }
    Deliver(packet);
}

void Link::Deliver(const silkroad::net::Packet &packet) {
    // 0xB203 {u8 result, u16 inner opcode, payload}: the console re-posts a relayed module reply under its
    // inner opcode (SMC.exe FUN_00423ee0); result 02 is the failure {02, u16 body, u16 opcode} and stays 0xB203.
    if (packet.opcode == kOpShardReply && packet.body.size() >= 3 && packet.body[0] != 0x02) {
        silkroad::net::Packet inner;
        inner.opcode = static_cast<uint16_t>(packet.body[1] | (packet.body[2] << 8));
        inner.body.assign(packet.body.begin() + 3, packet.body.end());
        DeliverPlain(inner);   // unwrapped once: a nested 0xB203 is not unwrapped again
        return;
    }
    DeliverPlain(packet);
}

void Link::DeliverPlain(const silkroad::net::Packet &packet) {
    if (logging_in_) {
        if (packet.opcode == kOpIdent && !login_sent_) {
            std::string name;
            if (ParseIdentName(packet, name) && NameIs(name, kManagerName)) {
                if (!SendLoginRequest()) {
                    login_done_ = true;
                    login_result_ = LoginError::Transport;
                } else {
                    login_sent_ = true;
                }
            } else {
                login_done_ = true;   // retail closes the session on any other peer
                login_result_ = LoginError::Transport;
            }
        } else if (packet.opcode == kOpLoginResult && login_sent_) {
            login_done_ = true;
            login_result_ = ParseLoginResult(packet);
        }
    }
    auto it = handlers_.find(packet.opcode);
    if (it != handlers_.end() && it->second) it->second(packet);
    else unhandled_[packet.opcode] = packet;   // last frame per opcode, for TakeUnhandled
}

bool Link::TakeUnhandled(uint16_t opcode, silkroad::net::Packet &out) {
    auto it = unhandled_.find(opcode);
    if (it == unhandled_.end()) return false;
    out = std::move(it->second);
    unhandled_.erase(it);
    return true;
}

void Link::MaybeKeepAlive() {
    if (options_.keepalive_idle_ms <= 0 || !connected_ || !keepalive_armed_) return;
    if (clock_() - last_send_ms_ >= static_cast<uint64_t>(options_.keepalive_idle_ms)) {
        Send(BuildKeepAlive());
    }
}

bool Link::Pump(int timeout_ms) {
    MaybeKeepAlive();
    return StepOnce(timeout_ms) == Step::Got;
}

bool Link::SendLoginRequest() {
    const silkroad::net::Packet login = BuildLoginRequest(login_user_, login_pass_);
    if (login.opcode == 0) return false;
    if (!SendFrame(login, false)) return false;
    // Retail sets its connected flag, which gates the keep-alive, right after this send (SMC.exe FUN_00423960);
    // the idle clock starts here.
    last_send_ms_ = clock_();
    keepalive_armed_ = true;
    return true;
}

LoginError Link::Handshake(uint64_t deadline) {
    auto recv_plain = [&](silkroad::net::Packet &p) {
        while (true) {
            const uint64_t now = clock_();
            if (now >= deadline) return LoginError::Timeout;
            if (transport_.WaitReadable(static_cast<int>(std::min<uint64_t>(deadline - now, 200)))) break;
        }
        return RecvFrame(p) ? LoginError::None : LoginError::Transport;
    };
    silkroad::net::Packet hello;
    LoginError e = recv_plain(hello);
    if (e != LoginError::None) return e;
    if (hello.opcode != kOpHandshake) return LoginError::Transport;

    silkroad::net::Packet ack;
    ack.opcode = kOpHandshakeAck;
    if (hello.body.size() == 1 && hello.body[0] == 0x01) {   // cleartext variant (certification authority)
        return Send(ack) ? LoginError::None : LoginError::Transport;
    }
    if (!security_.BeginClientHandshake(hello.body.data(), hello.body.size())) return LoginError::Transport;
    silkroad::net::Packet response;
    response.opcode = kOpHandshake;
    response.body = security_.BuildClientResponse();
    secured_ = true;
    if (!Send(response)) return LoginError::Transport;
    silkroad::net::Packet proof;
    e = recv_plain(proof);
    if (e != LoginError::None) return e;
    if (proof.opcode != kOpHandshake || proof.body.size() != 9 || proof.body[0] != 0x10 ||
        !security_.AcceptServerProof(proof.body.data() + 1, 8)) {
        return LoginError::Transport;
    }
    return Send(ack) ? LoginError::None : LoginError::Transport;
}

std::vector<uint16_t> Architecture::ShardIds() const {
    std::vector<uint16_t> ids;
    for (const auto &rec : lists[kArchitectureShardList]) {
        ids.push_back(static_cast<uint16_t>(rec[0] | (rec[1] << 8)));
    }
    return ids;
}

namespace {
uint16_t U16At(const std::vector<uint8_t> &rec, size_t pos) { return static_cast<uint16_t>(rec[pos] | (rec[pos + 1] << 8)); }

// A fixed-size text field: up to the first zero byte.
std::string TextAt(const std::vector<uint8_t> &rec, size_t pos, size_t size) {
    const auto begin = rec.begin() + pos;
    return std::string(begin, std::find(begin, begin + size, uint8_t(0)));
}
}  // namespace

// Process record (0x28): u16 id, u16 shard at +4, u32 machine address at +6, u8 program at +0xa, u16 certifier at +0xc, u16 port at +0xe,
// u32 state at +0x10. The machine is the 0x47 record whose u32 at +0 equals the address; its u16 at +0x45 is the MachineManager node id
// (SMC.exe FUN_00405910 keys the machines by that address; ServerControl.dll FUN_10007dd0 reads `+0x45` of the process's machine).
std::vector<ServerProcess> Architecture::Servers() const {
    std::vector<ServerProcess> servers;
    for (const auto &rec : lists[kArchitectureServerList]) {
        ServerProcess s;
        s.id = U16At(rec, 0);
        s.shard_id = U16At(rec, 4);
        s.certifier_id = U16At(rec, 0xc);
        const uint32_t address = static_cast<uint32_t>(U16At(rec, 6)) | (static_cast<uint32_t>(U16At(rec, 8)) << 16);
        for (const auto &machine : lists[kArchitectureMachineList]) {
            const uint32_t key = static_cast<uint32_t>(U16At(machine, 0)) | (static_cast<uint32_t>(U16At(machine, 2)) << 16);
            if (key == address) {
                s.machine_manager_id = U16At(machine, 0x45);
                break;
            }
        }
        s.port = U16At(rec, 0xe);
        s.state = static_cast<uint32_t>(U16At(rec, 0x10)) | (static_cast<uint32_t>(U16At(rec, 0x12)) << 16);
        for (const auto &program : lists[kArchitectureProgramList]) {
            if (program[0] == rec[0xa]) {
                s.program = TextAt(program, 1, 64);
                break;
            }
        }
        servers.push_back(std::move(s));
    }
    return servers;
}

// Shard record (0x22f): u16 id, 32-byte name at +4, u16 max users at +0x224, u16 ShardManager id at +0x226, u16 users at +0x22d.
std::vector<ShardInfo> Architecture::Shards() const {
    std::vector<ShardInfo> shards;
    for (const auto &rec : lists[kArchitectureShardList]) {
        ShardInfo s;
        s.id = U16At(rec, 0);
        s.name = TextAt(rec, 4, 32);
        s.max_users = U16At(rec, 0x224);
        s.shard_manager_id = U16At(rec, 0x226);
        s.users = U16At(rec, kShardUsersOffset);
        shards.push_back(std::move(s));
    }
    return shards;
}

silkroad::net::Packet BuildArchitectureRequest() {
    silkroad::net::Packet p;
    p.opcode = kOpArchitectureRequest;
    return p;
}

silkroad::net::Packet BuildUserPollRequest() {
    silkroad::net::Packet p;
    p.opcode = kOpUserPollRequest;
    return p;
}

// Nine `{ [u8 01][record] }* [u8 00]` lists, nothing after the ninth terminator.
bool ParseArchitecture(const silkroad::net::Packet &packet, Architecture &out, std::string &why) {
    if (packet.opcode != kOpArchitecture) {
        why = "not a 0xB002 frame";
        return false;
    }
    Architecture arch;
    size_t pos = 0;
    const std::vector<uint8_t> &b = packet.body;
    for (size_t list = 0; list < kArchitectureListCount; ++list) {
        const size_t size = kArchitectureRecordSize[list];
        while (true) {
            if (pos >= b.size()) {
                why = "truncated: list " + std::to_string(list) + " has no terminator";
                return false;
            }
            const uint8_t more = b[pos++];
            if (more == 0) break;
            if (more != 1) {
                why = "list " + std::to_string(list) + ": continuation byte is neither 00 nor 01";
                return false;
            }
            if (pos + size > b.size()) {
                why = "truncated: list " + std::to_string(list) + " record";
                return false;
            }
            arch.lists[list].emplace_back(b.begin() + pos, b.begin() + pos + size);
            pos += size;
        }
    }
    if (pos != b.size()) {
        why = "bytes left after the ninth list";
        return false;
    }
    out = std::move(arch);
    return true;
}

bool ParseUserPoll(const silkroad::net::Packet &packet, UserPoll &out, std::string &why) {
    if (packet.opcode != kOpUserPoll) {
        why = "not a 0xB204 frame";
        return false;
    }
    const std::vector<uint8_t> &b = packet.body;
    auto u32 = [&](size_t at) {
        return static_cast<uint32_t>(b[at]) | (static_cast<uint32_t>(b[at + 1]) << 8) |
               (static_cast<uint32_t>(b[at + 2]) << 16) | (static_cast<uint32_t>(b[at + 3]) << 24);
    };
    if (b.size() < 14) {
        why = "truncated: the fixed part is 14 bytes";
        return false;
    }
    UserPoll poll;
    poll.b0 = b[0];
    poll.total = u32(1);
    poll.second = u32(5);
    poll.third = u32(9);
    const size_t n = b[13];
    if (b.size() != 14 + n * 4) {
        why = "the body does not hold exactly the announced shard entries";
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        const size_t at = 14 + i * 4;
        UserPoll::Shard s;
        s.id = static_cast<uint16_t>(b[at] | (b[at + 1] << 8));
        s.users = static_cast<uint16_t>(b[at + 2] | (b[at + 3] << 8));
        poll.shards.push_back(s);
    }
    out = std::move(poll);
    return true;
}

LoginError Link::Login(const std::string &user, const std::string &pass, int timeout_ms) {
    if (options_.target != Target::Vsro) return LoginError::UnsupportedTarget;
    if (user.size() > kMaxCredentialChars || pass.size() > kMaxCredentialChars) {
        return LoginError::BadCredentials;   // the console's own input buffers are 0x104 bytes
    }
    const uint64_t deadline = clock_() + static_cast<uint64_t>(std::max(timeout_ms, 0));
    login_user_ = user;
    login_pass_ = pass;
    login_sent_ = login_done_ = false;
    login_result_ = LoginError::Transport;

    if (options_.security_handshake) {
        const LoginError e = Handshake(deadline);
        if (e != LoginError::None) return e;
    }

    if (!SendFrame(BuildIdentRequest(), false)) return LoginError::Transport;

    logging_in_ = true;
    LoginError out = LoginError::Timeout;
    while (!login_done_) {
        const uint64_t now = clock_();
        if (now >= deadline) break;
        MaybeKeepAlive();
        const Step s = StepOnce(static_cast<int>(std::min<uint64_t>(deadline - now, 200)));
        if (s == Step::Dead) { out = LoginError::Transport; break; }
    }
    if (login_done_) out = login_result_;
    logging_in_ = false;
    logged_in_ = (out == LoginError::None);
    // Retail answers a successful 0xB001 with an empty 0x7002 straight to the net engine, so the idle clock is not
    // refreshed (SMC.exe FUN_00423c80).
    if (logged_in_ && options_.request_architecture) SendFrame(BuildArchitectureRequest(), false);
    return out;
}

} // namespace silkroad::smc
