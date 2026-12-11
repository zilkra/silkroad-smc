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

namespace smc {

// How a console login ended. Refusals are the 0xB001 bodies of docs/console-session.md (b).
enum class LoginError { None, BadCredentials, DbError, Version, Timeout, Transport };

// The service-manager console's session with the GlobalManager: security handshake, operator
// login, keep-alive, the shard relay, and "massive" (0x600D) reassembly. Plugin codecs sit on top
// of Send / SendToShard / On. One thread pumps; Send may be called from any thread.
class Link {
public:
    struct Options {
        bool security_handshake = true;   // run 0x5000/0x9000 first (false: a bare frame stream, for tests)
        int keepalive_idle_ms = 5000;     // 0x2002 after this much send-idle time (SMC.exe.c:27477)
    };

    explicit Link(silkroad::net::ByteTransport &transport);
    Link(silkroad::net::ByteTransport &transport, const Options &options);

    // Handshake, identify, answer the GlobalManager's ident with 0x7001, wait for 0xB001.
    LoginError Login(const std::string &user, const std::string &pass, int timeout_ms);

    bool Send(const silkroad::net::Packet &packet);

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

} // namespace smc
