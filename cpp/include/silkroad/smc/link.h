#pragma once

#include "silkroad/net/byte_transport.h"
#include "silkroad/net/multipart.h"
#include "silkroad/net/packet.h"
#include "silkroad/net/sro_security.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace silkroad::smc {

// The game build the GlobalManager belongs to. Most messages are the same in both; a codec that differs takes the target.
// IsroR is reserved: its messages are not implemented yet, so Link::Login refuses it before anything is sent.
enum class Target { Vsro, IsroR };

// Session messages the console sends or reads outside any plugin (docs/console-session.md, section f).
constexpr uint16_t kOpArchitectureRequest = 0x7002;   // empty body, sent once right after a successful 0xB001
constexpr uint16_t kOpArchitecture = 0xb002;          // the server architecture, nine record lists
constexpr uint16_t kOpUserPollRequest = 0x7204;       // empty body; retail repeats it on its 1666 ms timer
constexpr uint16_t kOpUserPoll = 0xb204;              // concurrent-user counts
// The answer of a relay: the module's reply under its own opcode, or {02, u16 body id, u16 inner opcode} when nobody took it.
constexpr uint16_t kOpShardReply = 0xb203;

// 0xB002 body: nine lists in this order, each `{ [u8 01][record] }* [u8 00]`. The record sizes are the literal
// read lengths of the console's reader (SMC.exe FUN_00405910) and of the GlobalManager's writer.
constexpr size_t kArchitectureListCount = 9;
constexpr size_t kArchitectureRecordSize[kArchitectureListCount] = {0x41, 0x41, 0x123, 0x122, 0x06, 0x22f, 0x47, 0x28, 0x11};
constexpr size_t kArchitectureShardList = 5;          // the 0x22f records are the shards
constexpr size_t kShardUsersOffset = 0x22d;           // u16 online users inside a shard record
constexpr size_t kArchitectureProgramList = 0;        // the first 0x41 records: u8 program id, 64-byte name
constexpr size_t kArchitectureMachineList = 6;        // the 0x47 records are the machines: u32 address at +0, u16 MachineManager node id at +0x45
constexpr size_t kArchitectureServerList = 7;         // the 0x28 records are the server processes

// The run state of a server process. Retail offers a launch only in state 0 or 8 and calls 4 and 5 "Standby and
// Operating" (ServerControl.dll); a notice needs 5, "operating" (SR_Notice.dll). Other values have no known name.
constexpr uint32_t kServerOffline = 0;
constexpr uint32_t kServerStandby = 4;
constexpr uint32_t kServerOperating = 5;
constexpr uint32_t kServerClosed = 8;

// One server process of the cluster. `id` is the body id or node id that the shard relay and the ServerControl
// requests take.
struct ServerProcess {
    uint16_t id = 0;
    uint16_t shard_id = 0;       // 0 for a process that serves no single shard
    uint16_t certifier_id = 0;   // the process it certifies against
    uint16_t machine_manager_id = 0;   // node id of the MachineManager of the machine it runs on; 0 when the machine is not listed
    uint16_t port = 0;
    uint32_t state = 0;
    std::string program;         // for example "SR_ShardManager"; empty when the program list does not name it
};

struct ShardInfo {
    uint16_t id = 0;
    uint16_t users = 0;
    uint16_t max_users = 0;
    uint16_t shard_manager_id = 0;   // the body id for Link::SendToShard (the shard record word at +0x226)
    std::string name;
};

// The raw shard records have fields for the database connection strings: never print or log them.
struct Architecture {
    std::vector<std::vector<uint8_t>> lists[kArchitectureListCount];   // raw records, in wire order
    // Shard id (record +0, u16) of every shard record.
    std::vector<uint16_t> ShardIds() const;
    std::vector<ServerProcess> Servers() const;
    std::vector<ShardInfo> Shards() const;
};
bool ParseArchitecture(const silkroad::net::Packet &packet, Architecture &out, std::string &why);
silkroad::net::Packet BuildArchitectureRequest();

// 0xB204 body: [u8 b0][u32 total][u32 second][u32 third][u8 n] then n * ([u16 shard id][u16 users]).
// Unconfirmed: what b0, second and third count (the GlobalManager resets `second` when the day changes).
struct UserPoll {
    uint8_t b0 = 0;
    uint32_t total = 0;
    uint32_t second = 0;
    uint32_t third = 0;
    struct Shard {
        uint16_t id = 0;
        uint16_t users = 0;
    };
    std::vector<Shard> shards;
};
bool ParseUserPoll(const silkroad::net::Packet &packet, UserPoll &out, std::string &why);
silkroad::net::Packet BuildUserPollRequest();

// How a console login ended. Refusals are the 0xB001 bodies of docs/console-session.md (b):
// {02} and {02 01} Version, {02 02} BadCredentials ("invalid user info"), {02 03} DbError ("server internal error"),
// {02 04} AccessDenied (the account is known but lacks the console login permission). Retail: SMC.exe FUN_00423c80.
// UnsupportedTarget is ours: Options::target names a game build the library cannot talk to yet.
enum class LoginError { None, BadCredentials, DbError, Version, Timeout, Transport, AccessDenied, UnsupportedTarget };

// Session messages as plain codecs (no link needed); the shared test vectors (session.txt of the game build folder) pin them.
// 0x2002 keep-alive: empty body.
silkroad::net::Packet BuildKeepAlive();
// 0x2001 console ident: [u16 len]"ServiceManager"[u8 0].
silkroad::net::Packet BuildIdentRequest();
// The peer name of a 0x2001 ident: [u16 len][name]... Returns false for another opcode or a body shorter than its length.
bool ParseIdentName(const silkroad::net::Packet &packet, std::string &name);
// 0x7001 login: [u16 len]user, [u16 len]MD5hex(password), [u16 len]MD5hex(""), u32 0x18. Opcode 0 (nothing to send)
// when user or password is longer than the console's 0x103 character buffers.
silkroad::net::Packet BuildLoginRequest(const std::string &user, const std::string &pass);
// 0xB001 answer -> None (first byte 01) or the refusal it maps to; Transport for a packet that is not 0xB001.
LoginError ParseLoginResult(const silkroad::net::Packet &packet);

// The service-manager console's session with the GlobalManager: security handshake, operator
// login, keep-alive, the shard relay, and "massive" (0x600D) reassembly. Plugin codecs sit on top
// of Send / SendToShard / On. One thread pumps; Send may be called from any thread.
class Link {
public:
    struct Options {
        Target target = Target::Vsro;     // the game build of the server; fixed for the life of the link
        bool security_handshake = true;   // run 0x5000/0x9000 first (false: a bare frame stream, for tests)
        int keepalive_idle_ms = 5000;     // 0x2002 after this much send-idle time (SMC.exe FUN_00423b80)
        bool request_architecture = true; // 0x7002 right after a successful login, as retail does (SMC.exe FUN_00423c80)
    };

    explicit Link(silkroad::net::ByteTransport &transport);
    Link(silkroad::net::ByteTransport &transport, const Options &options);

    // Handshake, identify, answer the GlobalManager's ident with 0x7001, wait for 0xB001.
    LoginError Login(const std::string &user, const std::string &pass, int timeout_ms);

    bool Send(const silkroad::net::Packet &packet);

    // Like Send, but the frame does not refresh the keep-alive idle clock: retail sends its 0x7204 status poll and the
    // 0x7002 straight to the net engine, so only plugin traffic (Send) and the keep-alive itself count as activity.
    bool SendDirect(const silkroad::net::Packet &packet);

    // 0x7203 {u16 body, u16 opcode, payload}: ask the GlobalManager to forward `inner` to the
    // module with ServerBody id `shard_body_id` (retail resolves a shard id to its ShardManager
    // body first; the caller supplies the body id).
    bool SendToShard(uint16_t shard_body_id, const silkroad::net::Packet &inner);

    // Handler for a received opcode (a reassembled massive message is delivered under its inner
    // opcode). One handler per opcode; a second On replaces the first (a fan-out is a later task).
    void On(uint16_t opcode, std::function<void(const silkroad::net::Packet &)> handler);

    // Remove the handler for `opcode`. Call it only from outside a handler (a wait helper after its wait).
    void Off(uint16_t opcode);

    // Wait up to timeout_ms for one frame and deliver it (sending a keep-alive first when due).
    // true = a frame was consumed; false = nothing arrived, or the link died (see connected()).
    bool Pump(int timeout_ms);

    // The last frame that arrived for `opcode` while no handler was registered (e.g. the GlobalManager's 0x2005 push
    // right after login). Returns true and removes it; false when there is none.
    bool TakeUnhandled(uint16_t opcode, silkroad::net::Packet &out);

    bool connected() const { return connected_; }
    bool logged_in() const { return logged_in_; }
    Target target() const { return options_.target; }

    // Massive-message frames refused plus half-built messages discarded (each is also logged).
    size_t multipart_drops() const { return multipart_drops_; }

    // Test seam: a millisecond clock (default steady_clock).
    void SetClock(std::function<uint64_t()> now_ms) {
        clock_ = std::move(now_ms);
        last_send_ms_ = clock_();
    }

private:
    enum class Step { Got, Idle, Dead };

    bool RecvFrame(silkroad::net::Packet &out);
    bool RecvFrameUntil(silkroad::net::Packet &out, uint64_t deadline);
    bool RecvBounded(uint8_t *data, size_t len, uint64_t deadline);
    Step StepOnce(int timeout_ms);
    void Route(const silkroad::net::Packet &packet);
    void Deliver(const silkroad::net::Packet &packet);
    void DeliverPlain(const silkroad::net::Packet &packet);
    void MaybeKeepAlive();
    LoginError Handshake(uint64_t deadline);
    bool SendLoginRequest();
    bool SendFrame(const silkroad::net::Packet &packet, bool mark_idle);

    silkroad::net::ByteTransport &transport_;
    Options options_;
    std::function<uint64_t()> clock_;
    silkroad::net::SroSecurity security_;
    bool secured_ = false;     // frames are stamped with the negotiated count/CRC
    std::atomic<bool> connected_{true};
    bool logged_in_ = false;
    bool timed_out_ = false;   // the last RecvFrame gave up on a stalled peer

    std::mutex send_mu_;
    std::atomic<uint64_t> last_send_ms_{0};

    silkroad::net::Multipart multipart_;
    size_t multipart_drops_ = 0;
    std::atomic<bool> keepalive_armed_{false};   // retail: only once the 0x7001 has gone out
    std::map<uint16_t, std::function<void(const silkroad::net::Packet &)>> handlers_;
    std::map<uint16_t, silkroad::net::Packet> unhandled_;

    // login in progress
    bool logging_in_ = false;
    bool login_sent_ = false;
    bool login_done_ = false;
    LoginError login_result_ = LoginError::Transport;
    std::string login_user_, login_pass_;
};

// Scope guard for a verb's temporary handlers: handlers that capture the verb's locals must not outlive it.
// Add() the opcodes the verb registers with Link::On; every return path then runs Link::Off for each.
class HandlerScope {
public:
    explicit HandlerScope(Link &link) : link_(link) {}
    HandlerScope(const HandlerScope &) = delete;
    HandlerScope &operator=(const HandlerScope &) = delete;
    ~HandlerScope() {
        for (uint16_t op : ops_) link_.Off(op);
    }
    void Add(uint16_t opcode) { ops_.push_back(opcode); }

private:
    Link &link_;
    std::vector<uint16_t> ops_;
};

} // namespace silkroad::smc
