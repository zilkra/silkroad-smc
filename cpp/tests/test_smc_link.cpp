// silkroad::smc::Link and silkroad::net::Multipart: the session core of the console. Frames are scripted through an in-memory
// ByteTransport.
// Layouts: docs/console-session.md.
#include "check.h"
#include "silkroad/smc/link.h"
#include "silkroad/net/multipart.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace {

// One direction of bytes, thread-safe. closed = the writer is gone.
struct Pipe {
    std::mutex mu;
    std::condition_variable cv;
    std::deque<uint8_t> bytes;
    bool closed = false;

    void Push(const std::vector<uint8_t> &b) {
        std::lock_guard<std::mutex> l(mu);
        bytes.insert(bytes.end(), b.begin(), b.end());
        cv.notify_all();
    }
    void Close() {
        std::lock_guard<std::mutex> l(mu);
        closed = true;
        cv.notify_all();
    }
    bool WaitAny(int ms) {
        std::unique_lock<std::mutex> l(mu);
        cv.wait_for(l, std::chrono::milliseconds(ms), [&] { return !bytes.empty() || closed; });
        return !bytes.empty() || closed;
    }
    bool Read(uint8_t *out, int len, int cap_ms = 5000) {
        std::unique_lock<std::mutex> l(mu);
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(cap_ms);
        while (static_cast<int>(bytes.size()) < len) {
            if (closed || cv.wait_until(l, until) == std::cv_status::timeout) return false;
        }
        for (int i = 0; i < len; ++i) { out[i] = bytes.front(); bytes.pop_front(); }
        return true;
    }
};

// The console's end: reads rx, writes tx. `on_send` sees every complete frame the Link sends.
struct FakeTransport : silkroad::net::ByteTransport {
    std::shared_ptr<Pipe> rx = std::make_shared<Pipe>();
    std::shared_ptr<Pipe> tx = std::make_shared<Pipe>();
    std::vector<uint8_t> sent;
    std::function<void(const silkroad::net::Packet &)> on_send;

    bool SendAll(const uint8_t *d, int n) override {
        if (tx->closed) return false;
        const std::vector<uint8_t> chunk(d, d + n);
        sent.insert(sent.end(), chunk.begin(), chunk.end());
        tx->Push(chunk);
        if (on_send) on_send(silkroad::net::Packet::Parse(chunk));   // Link sends one whole frame per call
        return true;
    }
    bool RecvAll(uint8_t *d, int n) override { return rx->Read(d, n); }
    bool WaitReadable(int ms) override { return rx->WaitAny(ms < 5 ? ms : ms > 20 ? 20 : ms); }
    void Close() override { tx->Close(); rx->Close(); }

    void Feed(const silkroad::net::Packet &p) { rx->Push(p.Frame(nullptr, false)); }
    void FeedMassive(const std::vector<uint8_t> &payload, uint16_t inner, size_t chunk) {
        silkroad::net::Packet a;
        a.opcode = 0x600d;
        const size_t n = (payload.size() + chunk - 1) / chunk;
        a.body = {0x01, uint8_t(n), uint8_t(n >> 8), uint8_t(inner), uint8_t(inner >> 8)};
        Feed(a);
        for (size_t i = 0; i < payload.size(); i += chunk) {
            silkroad::net::Packet d;
            d.opcode = 0x600d;
            d.body.push_back(0x00);
            d.body.insert(d.body.end(), payload.begin() + i, payload.begin() + std::min(payload.size(), i + chunk));
            Feed(d);
        }
    }
    std::vector<silkroad::net::Packet> Sent() const {
        std::vector<silkroad::net::Packet> out;
        size_t i = 0;
        while (i + 6 <= sent.size()) {
            const size_t body = (sent[i] | (sent[i + 1] << 8)) & 0x7fff;
            std::vector<uint8_t> f(sent.begin() + i, sent.begin() + i + 6 + body);
            out.push_back(silkroad::net::Packet::Parse(f));
            i += 6 + body;
        }
        return out;
    }
};

const std::vector<uint8_t> kGmIdent = {0x0d, 0x00, 'G', 'l', 'o', 'b', 'a', 'l', 'M', 'a', 'n', 'a', 'g', 'e', 'r', 0x00};

silkroad::net::Packet Pk(uint16_t op, std::vector<uint8_t> body = {}) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

silkroad::smc::Link::Options Bare() {
    silkroad::smc::Link::Options o;
    o.security_handshake = false;
    return o;
}

// The exact 0x7001 body for user "admin", password "123123123":
// [len]user, [len]MD5hex(pass), [len]MD5hex(""), u32 0x18.
std::vector<uint8_t> WantLoginBody() {
    std::vector<uint8_t> b = {0x05, 0x00, 'a', 'd', 'm', 'i', 'n', 0x20, 0x00};
    const char *pw = "f5bb0c8de146c67b44babbf4e6584cc0";
    const char *empty = "d41d8cd98f00b204e9800998ecf8427e";
    b.insert(b.end(), pw, pw + 32);
    b.push_back(0x20);
    b.push_back(0x00);
    b.insert(b.end(), empty, empty + 32);
    b.insert(b.end(), {0x18, 0x00, 0x00, 0x00});
    return b;
}

silkroad::smc::LoginError RunRefusal(const std::vector<uint8_t> &refusal) {
    FakeTransport t;
    silkroad::smc::Link link(t, Bare());
    t.Feed(Pk(0x2001, kGmIdent));
    t.Feed(Pk(0xb001, refusal));
    return link.Login("admin", "123123123", 2000);
}

} // namespace

int run_smc_link_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    // -- test_smc_link_login_success: GM ident, 0x2005, 0x6005, 0xB001 {01} -> None; 0x7001 is byte exact.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        int got2005 = 0, got6005 = 0;
        link.On(0x2005, [&](const silkroad::net::Packet &) { ++got2005; });
        link.On(0x6005, [&](const silkroad::net::Packet &) { ++got6005; });
        t.Feed(Pk(0x2001, kGmIdent));
        t.Feed(Pk(0x2005, {0x01, 0x00, 0x01, 0x02, 0x00, 0x05, 0x00, 0x00, 0x00, 0x02}));
        t.Feed(Pk(0x6005, {0x03, 0x00, 0x02, 0x00, 0x02}));
        t.Feed(Pk(0xb001, {0x01}));
        const silkroad::smc::LoginError e = link.Login("admin", "123123123", 2000);
        check::is_true(e == silkroad::smc::LoginError::None, "test_smc_link_login_success/none");
        check::is_true(link.logged_in(), "test_smc_link_login_success/flag");
        check::eq_u(got2005, 1u, "test_smc_link_login_success/2005_delivered");
        check::eq_u(got6005, 1u, "test_smc_link_login_success/6005_delivered");
        const std::vector<silkroad::net::Packet> sent = t.Sent();
        check::eq_u(static_cast<unsigned>(sent.size()), 3u, "test_smc_link_login_success/sent_count");
        if (sent.size() == 3) {
            check::is_true(sent[2].opcode == 0x7002 && sent[2].body.empty(), "test_smc_link_login_success/7002_after_login");
            check::eq_u(sent[0].opcode, 0x2001u, "test_smc_link_login_success/ident_op");
            const std::vector<uint8_t> want_ident = {0x0e, 0x00, 'S', 'e', 'r', 'v', 'i', 'c', 'e', 'M', 'a', 'n', 'a', 'g', 'e', 'r', 0x00};
            check::is_true(sent[0].body == want_ident, "test_smc_link_login_success/ident_body");
            check::eq_u(sent[1].opcode, 0x7001u, "test_smc_link_login_success/7001_op");
            check::is_true(sent[1].body == WantLoginBody(), "test_smc_link_login_success/7001_bytes");
        }
    }
    done("test_smc_link_login_success");
    // The result may also arrive inside a 0x600D massive message (what the GM really sends).
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        t.Feed(Pk(0x2001, kGmIdent));
        t.FeedMassive({0x01, 0x01, 0xaa, 0xbb}, 0xb001, 2);
        check::is_true(link.Login("admin", "123123123", 2000) == silkroad::smc::LoginError::None, "test_smc_link_login_success/massive_result");
    }
    done("test_smc_link_login_success (incl. massive result)");

    // -- test_smc_link_login_refusals: {02} version, {02 02} credentials, {02 03} database.
    check::is_true(RunRefusal({0x02}) == silkroad::smc::LoginError::Version, "test_smc_link_login_refusals/version");
    check::is_true(RunRefusal({0x02, 0x02}) == silkroad::smc::LoginError::BadCredentials, "test_smc_link_login_refusals/credentials");
    check::is_true(RunRefusal({0x02, 0x03}) == silkroad::smc::LoginError::DbError, "test_smc_link_login_refusals/db");
    check::is_true(RunRefusal({0x02, 0x04}) == silkroad::smc::LoginError::AccessDenied, "test_smc_link_login_refusals/access_denied");
    {   // retail compares the peer name without case (CompareStringA, NORM_IGNORECASE)
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        std::vector<uint8_t> lower = kGmIdent;
        for (size_t i = 2; i < lower.size(); ++i) if (lower[i] >= 'A' && lower[i] <= 'Z') lower[i] = static_cast<uint8_t>(lower[i] + 32);
        t.Feed(Pk(0x2001, lower));
        t.Feed(Pk(0xb001, {0x01}));
        check::is_true(link.Login("admin", "123123123", 2000) == silkroad::smc::LoginError::None, "test_smc_link_login_refusals/peer_name_case");
    }
    done("test_smc_link_login_refusals");

    {   // a game build the library cannot talk to yet: refused, and nothing is sent
        FakeTransport t;
        silkroad::smc::Link::Options options = Bare();
        check::is_true(options.target == silkroad::smc::Target::Vsro, "smc_link_target/default");
        options.target = silkroad::smc::Target::IsroR;
        silkroad::smc::Link link(t, options);
        check::is_true(link.target() == silkroad::smc::Target::IsroR, "smc_link_target/kept");
        check::is_true(link.Login("admin", "x", 2000) == silkroad::smc::LoginError::UnsupportedTarget, "smc_link_target/refused");
        check::is_true(t.Sent().empty(), "smc_link_target/nothing_sent");
    }

    // Timeout / transport / wrong peer.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        check::is_true(link.Login("admin", "x", 60) == silkroad::smc::LoginError::Timeout, "smc_link_login_timeout");
    }
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        t.rx->Close();
        check::is_true(link.Login("admin", "x", 2000) == silkroad::smc::LoginError::Transport, "smc_link_login_closed");
    }
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        t.Feed(Pk(0x2001, {0x0c, 0x00, 'S', 'o', 'm', 'e', 'O', 't', 'h', 'e', 'r', 'X', 'Y', 0x00}));
        check::is_true(link.Login("admin", "x", 2000) == silkroad::smc::LoginError::Transport, "smc_link_login_wrong_peer");
        check::eq_u(static_cast<unsigned>(t.Sent().size()), 1u, "smc_link_login_wrong_peer_no_7001");
    }

    // -- test_smc_link_relay_bytes: SendToShard(7, {0x7302, ...}) is exactly 0x7203 {u16 body, u16 op, payload}.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        check::is_true(link.SendToShard(7, Pk(0x7302, {0xaa, 0xbb})), "test_smc_link_relay_bytes/sent");
        const std::vector<uint8_t> want = {0x06, 0x00, 0x03, 0x72, 0x00, 0x00, 0x07, 0x00, 0x02, 0x73, 0xaa, 0xbb};
        check::is_true(t.sent == want, "test_smc_link_relay_bytes/bytes");
    }
    done("test_smc_link_relay_bytes");

    // -- test_smc_link_multipart_interleaved: ordinary frames between the parts of a massive message.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        std::vector<std::string> order;
        std::vector<uint8_t> assembled;
        link.On(0xb002, [&](const silkroad::net::Packet &p) { order.push_back("b002"); assembled = p.body; });
        link.On(0x2005, [&](const silkroad::net::Packet &) { order.push_back("2005"); });
        link.On(0xb005, [&](const silkroad::net::Packet &) { order.push_back("b005"); });
        silkroad::net::Packet announce = Pk(0x600d, {0x01, 0x02, 0x00, 0x02, 0xb0});
        t.Feed(announce);
        t.Feed(Pk(0x2005, {0x00}));
        t.Feed(Pk(0x600d, {0x00, 1, 2, 3}));
        t.Feed(Pk(0xb005, {0x01}));
        t.Feed(Pk(0x600d, {0x00, 4, 5}));
        int pumped = 0;
        while (link.Pump(50)) ++pumped;
        check::eq_u(pumped, 5u, "test_smc_link_multipart_interleaved/frames");
        const std::vector<std::string> want = {"2005", "b005", "b002"};
        check::is_true(order == want, "test_smc_link_multipart_interleaved/order");
        check::is_true(assembled == std::vector<uint8_t>({1, 2, 3, 4, 5}), "test_smc_link_multipart_interleaved/bytes");
    }
    done("test_smc_link_multipart_interleaved");
    // silkroad::net::Multipart on its own.
    {
        silkroad::net::Multipart m;
        check::is_true(!m.Feed(Pk(0x600d, {0x00, 1})), "smc_multipart_data_without_announce");
        check::is_true(!m.Feed(Pk(0x2005, {0x01, 0, 0, 0, 0})), "smc_multipart_not_600d");
        check::is_true(m.Feed(Pk(0x600d, {0x01, 0x00, 0x00, 0x05, 0x20})), "smc_multipart_empty_announce");
        check::is_true(m.Complete(), "smc_multipart_empty_complete");
        const silkroad::net::Packet e = m.Take();
        check::eq_u(e.opcode, 0x2005u, "smc_multipart_empty_take_op");
        check::is_true(e.body.empty() && !m.Complete(), "smc_multipart_reset");
        check::is_true(m.Feed(Pk(0x600d, {0x01, 0x01, 0x00, 0x01, 0xb0})), "smc_multipart_announce1");
        check::is_true(!m.Complete(), "smc_multipart_incomplete");
        check::is_true(m.Take().opcode == 0, "smc_multipart_take_incomplete_empty");
        check::is_true(m.Feed(Pk(0x600d, {0x00, 9})) && m.Complete(), "smc_multipart_data1");
        check::is_true(!m.Feed(Pk(0x600d, {0x00, 9})), "smc_multipart_extra_chunk_refused");
        check::is_true(m.Take().body == std::vector<uint8_t>({9}), "smc_multipart_take_body");
        check::is_true(!m.Feed(Pk(0x600d, {0x01, 0xff, 0xff, 0, 0})), "smc_multipart_chunk_cap");
    }
    done("smc_multipart (unit)");

    // -- keep-alive: an empty 0x2002 once 5000 ms passed with nothing sent, only after login.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        uint64_t now = 1000;
        link.SetClock([&] { return now; });
        t.Feed(Pk(0x2001, kGmIdent));
        t.Feed(Pk(0xb001, {0x01}));
        check::is_true(link.Login("admin", "x", 2000) == silkroad::smc::LoginError::None, "smc_link_keepalive_login");
        link.Send(Pk(0x7005, {0x04, 0x00}));   // marks "last send" at 1000
        const size_t before = t.Sent().size();
        now = 5999;
        link.Pump(0);
        check::eq_u(static_cast<unsigned>(t.Sent().size()), static_cast<unsigned>(before), "smc_link_keepalive_not_yet");
        now = 6000;
        link.Pump(0);
        const std::vector<silkroad::net::Packet> s = t.Sent();
        check::is_true(s.size() == before + 1 && s.back().opcode == 0x2002 && s.back().body.empty(), "smc_link_keepalive_sent");
        link.Pump(0);
        check::eq_u(static_cast<unsigned>(t.Sent().size()), static_cast<unsigned>(before + 1), "smc_link_keepalive_not_repeated");
    }
    // A long gap before the GM's ident must NOT emit 0x2002 ahead of the 0x7001 (retail's flag is set after it).
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        uint64_t now = 0;
        link.SetClock([&] { now += 3000; return now; });   // every clock read is 3 s later
        t.Feed(Pk(0x2001, kGmIdent));
        t.Feed(Pk(0xb001, {0x01}));
        check::is_true(link.Login("admin", "x", 1000000000) == silkroad::smc::LoginError::None, "smc_link_keepalive_gap_login");
        size_t i7001 = 99, i2002 = 99, idx = 0;
        for (const silkroad::net::Packet &p : t.Sent()) {
            if (p.opcode == 0x7001) i7001 = idx;
            if (p.opcode == 0x2002 && i2002 == 99) i2002 = idx;
            ++idx;
        }
        check::is_true(i7001 != 99 && i2002 > i7001, "smc_link_keepalive_not_before_login");
    }
    // SetClock re-bases the idle clock: a clock far below the construction-time one must not fire at once.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        t.Feed(Pk(0x2001, kGmIdent));
        t.Feed(Pk(0xb001, {0x01}));
        uint64_t now = 10;
        link.SetClock([&] { return now; });
        link.Login("admin", "x", 2000);
        const size_t before = t.Sent().size();
        link.Pump(0);
        check::eq_u(static_cast<unsigned>(t.Sent().size()), static_cast<unsigned>(before), "smc_link_setclock_no_underflow");
    }
    // SendDirect (the 0x7204 status poll) does not count as activity: the keep-alive still goes out 5000 ms after the last Send.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        uint64_t now = 1000;
        link.SetClock([&] { return now; });
        t.Feed(Pk(0x2001, kGmIdent));
        t.Feed(Pk(0xb001, {0x01}));
        check::is_true(link.Login("admin", "x", 2000) == silkroad::smc::LoginError::None, "smc_link_senddirect_login");
        link.Send(Pk(0x7005, {0x04, 0x00}));   // activity at 1000
        now = 4000;
        check::is_true(link.SendDirect(Pk(0x7204)), "smc_link_senddirect_sent");
        const size_t before = t.Sent().size();
        now = 5999;
        link.Pump(0);
        check::eq_u(static_cast<unsigned>(t.Sent().size()), static_cast<unsigned>(before), "smc_link_senddirect_not_yet");
        now = 6000;
        link.Pump(0);
        const std::vector<silkroad::net::Packet> s = t.Sent();
        check::is_true(s.size() == before + 1 && s.back().opcode == 0x2002, "smc_link_senddirect_keepalive_still_due");
        // a plain Send at 6500 does push the next keep-alive out
        now = 6500;
        link.Send(Pk(0x7005, {0x04, 0x00}));
        const size_t after_send = t.Sent().size();
        now = 11499;
        link.Pump(0);
        check::eq_u(static_cast<unsigned>(t.Sent().size()), static_cast<unsigned>(after_send), "smc_link_send_defers_keepalive");
    }
    done("smc_link_keepalive");

    // A peer that sends part of a header and stalls must not hang Pump: the link drops after the 10 s bound.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        uint64_t now = 0;
        link.SetClock([&] { return now += 1000; });   // every clock read is 1 s later
        t.rx->Push({0x05, 0x00});                   // a 2-byte size field, then silence
        link.Pump(0);
        check::is_true(!link.connected(), "smc_link_stalled_peer_drops");
        check::is_true(now >= 10000 && now <= 13000, "smc_link_stalled_peer_bound_is_10s");
        // Off removes a handler: the next frame is unhandled again.
        FakeTransport t2;
        silkroad::smc::Link link2(t2, Bare());
        int hits = 0;
        link2.On(0xb002, [&](const silkroad::net::Packet &) { ++hits; });
        link2.Off(0xb002);
        t2.Feed(Pk(0xb002, {1}));
        link2.Pump(30);
        silkroad::net::Packet un;
        check::is_true(hits == 0 && link2.TakeUnhandled(0xb002, un), "smc_link_off_removes_handler");
    }

    // -- malformed / unexpected massive frames are dropped observably (counted + logged), never delivered.
    {
        auto run = [](const std::vector<silkroad::net::Packet> &frames, size_t &drops, std::vector<std::vector<uint8_t>> &got) {
            FakeTransport t;
            silkroad::smc::Link link(t, Bare());
            link.On(0xb002, [&](const silkroad::net::Packet &p) { got.push_back(p.body); });
            for (const silkroad::net::Packet &f : frames) t.Feed(f);
            while (link.Pump(30)) {}
            drops = link.multipart_drops();
        };
        size_t drops = 0;
        std::vector<std::vector<uint8_t>> got;
        const silkroad::net::Packet ann2 = Pk(0x600d, {0x01, 0x02, 0x00, 0x02, 0xb0});
        const silkroad::net::Packet ann1 = Pk(0x600d, {0x01, 0x01, 0x00, 0x02, 0xb0});
        // data with no announce
        run({Pk(0x600d, {0x00, 1})}, drops, got);
        check::is_true(drops == 1 && got.empty(), "smc_link_multipart_drop_no_announce");
        // bad announce size
        got.clear();
        run({Pk(0x600d, {0x01, 0x01, 0x00})}, drops, got);
        check::is_true(drops == 1 && got.empty(), "smc_link_multipart_drop_bad_announce");
        // truncated: one of two chunks, then the next message begins -> the partial one is discarded, not delivered
        got.clear();
        run({ann2, Pk(0x600d, {0x00, 1, 2}), ann1, Pk(0x600d, {0x00, 9})}, drops, got);
        check::is_true(drops == 1 && got.size() == 1 && got[0] == std::vector<uint8_t>({9}), "smc_link_multipart_drop_truncated");
        // restarted announce: same shape, the first message's bytes never leak into the second
        got.clear();
        run({ann1, ann1, Pk(0x600d, {0x00, 7, 7})}, drops, got);
        check::is_true(drops == 1 && got.size() == 1 && got[0] == std::vector<uint8_t>({7, 7}), "smc_link_multipart_drop_restarted_announce");
        // extra chunk after the message completed
        got.clear();
        run({ann1, Pk(0x600d, {0x00, 5}), Pk(0x600d, {0x00, 6})}, drops, got);
        check::is_true(drops == 1 && got.size() == 1 && got[0] == std::vector<uint8_t>({5}), "smc_link_multipart_drop_extra_chunk");
        // oversized: 600 chunks of 32000 bytes exceed the 16 MiB cap -> discarded, nothing delivered
        got.clear();
        std::vector<silkroad::net::Packet> big = {Pk(0x600d, {0x01, 0x58, 0x02, 0x02, 0xb0})};
        for (int i = 0; i < 600; ++i) {
            silkroad::net::Packet c = Pk(0x600d, {0x00});
            c.body.resize(32001, 0xcc);
            big.push_back(c);
        }
        run(big, drops, got);
        check::is_true(drops >= 2 && got.empty(), "smc_link_multipart_drop_oversized");
    }
    done("smc_link_multipart_drops");

    // -- 0xB203 relayed reply {u8 result, u16 inner opcode, payload} is delivered under the inner opcode;
    //    result 02 {02, u16 body, u16 opcode} (failure) stays 0xB203. GlobalManager sub_446770.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        std::vector<uint8_t> inner, failure;
        link.On(0xb302, [&](const silkroad::net::Packet &p) { inner = p.body; });
        link.On(0xb203, [&](const silkroad::net::Packet &p) { failure = p.body; });
        t.Feed(Pk(0xb203, {0x01, 0x02, 0xb3, 0xaa, 0xbb}));
        t.Feed(Pk(0xb203, {0x02, 0x07, 0x00, 0x02, 0x73}));
        while (link.Pump(50)) {}
        check::is_true(inner == std::vector<uint8_t>({0xaa, 0xbb}), "smc_link_b203_unwrapped");
        check::is_true(failure == std::vector<uint8_t>({0x02, 0x07, 0x00, 0x02, 0x73}), "smc_link_b203_failure_kept");
    }
    done("smc_link_b203");

    // -- the real 0x5000/0x9000 handshake against SroSecurity's server side.
    {
        FakeTransport t;
        silkroad::smc::Link link(t);
        silkroad::net::SroSecurity server;
        silkroad::net::ServerHandshakeState st = silkroad::net::SroSecurity::GenerateServerHandshake();
        server.BeginServerHandshake(st);
        server.InitializeCount(0x2d);
        server.InitializeCrc(0x06);
        const uint8_t seed[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        const std::vector<uint8_t> material = silkroad::net::SroSecurity::ServerMaterial20(st);
        t.Feed(Pk(0x5000, silkroad::net::SroSecurity::BuildHandshakeSetup(0x0e, 0x2d, 0x06, seed, material.data(), material.size())));
        std::vector<uint16_t> ops;
        t.on_send = [&](const silkroad::net::Packet &p) {
            ops.push_back(p.opcode);
            if (p.opcode == 0x5000) {
                uint8_t sig[8] = {};
                if (p.body.size() == 12 && server.AcceptClientResponse(p.body.data(), sig)) {
                    silkroad::net::Packet proof = Pk(0x5000, {0x10});
                    proof.body.insert(proof.body.end(), sig, sig + 8);
                    t.Feed(proof);
                }
            } else if (p.opcode == 0x2001) {
                t.Feed(Pk(0x2001, kGmIdent));
            } else if (p.opcode == 0x7001) {
                t.Feed(Pk(0xb001, {0x01}));
            }
        };
        check::is_true(link.Login("admin", "123123123", 3000) == silkroad::smc::LoginError::None, "smc_link_handshake_login");
        const std::vector<uint16_t> want = {0x5000, 0x9000, 0x2001, 0x7001, 0x7002};
        check::is_true(ops == want, "smc_link_handshake_sequence");
    }
    done("smc_link_handshake + keepalive + errors");

    // -- test_smc_link_take_unhandled: a push with no handler is kept (last per opcode) and handed out once.
    {
        FakeTransport t;
        silkroad::smc::Link link(t, Bare());
        t.Feed(Pk(0x2005, {0x01, 0x02}));
        t.Feed(Pk(0x2005, {0x03, 0x04, 0x05}));
        link.Pump(100);
        link.Pump(100);
        silkroad::net::Packet got;
        check::is_true(link.TakeUnhandled(0x2005, got), "test_smc_link_take_unhandled/first");
        check::is_true(got.opcode == 0x2005 && got.body == (std::vector<uint8_t>{0x03, 0x04, 0x05}),
                       "test_smc_link_take_unhandled/last_frame");
        check::is_true(!link.TakeUnhandled(0x2005, got), "test_smc_link_take_unhandled/second_false");
        check::is_true(!link.TakeUnhandled(0x1234, got), "test_smc_link_take_unhandled/other_false");
    }
    done("test_smc_link_take_unhandled");

    // 0x7204 request is empty; 0xB204 as the retail GlobalManager sent it (18 bytes: leading 0x16, three u32, one shard).
    {
        check::is_true(silkroad::smc::BuildUserPollRequest().opcode == 0x7204 && silkroad::smc::BuildUserPollRequest().body.empty(), "smc_poll_request");
        silkroad::smc::UserPoll poll;
        std::string why;
        const std::vector<uint8_t> body = {0x16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03, 0x00, 0x00, 0x00};
        check::is_true(silkroad::smc::ParseUserPoll(Pk(0xb204, body), poll, why), "smc_poll_parse");
        check::eq_u(poll.b0, 0x16u, "smc_poll_b0");
        check::eq_u(static_cast<unsigned>(poll.shards.size()), 1u, "smc_poll_shards");
        if (poll.shards.size() == 1) check::eq_u(poll.shards[0].id, 3u, "smc_poll_shard_id");
        std::vector<uint8_t> big = body;
        big[1] = 0x78; big[2] = 0x56; big[3] = 0x34; big[4] = 0x12;
        check::is_true(silkroad::smc::ParseUserPoll(Pk(0xb204, big), poll, why) && poll.total == 0x12345678u, "smc_poll_total_le");
        std::vector<uint8_t> shortb(body.begin(), body.end() - 1);
        check::is_true(!silkroad::smc::ParseUserPoll(Pk(0xb204, shortb), poll, why), "smc_poll_truncated");
        big = body; big.push_back(0);
        check::is_true(!silkroad::smc::ParseUserPoll(Pk(0xb204, big), poll, why), "smc_poll_trailing");
        check::is_true(!silkroad::smc::ParseUserPoll(Pk(0xb205, body), poll, why), "smc_poll_wrong_op");
    }
    done("test_smc_link_user_poll");

    // 0xB002: nine lists, each {01 record}* 00.
    {
        std::vector<uint8_t> body;
        for (size_t l = 0; l < silkroad::smc::kArchitectureListCount; ++l) {
            if (l == silkroad::smc::kArchitectureShardList) {
                for (uint16_t id : {uint16_t(3), uint16_t(0x102)}) {
                    body.push_back(1);
                    std::vector<uint8_t> rec(silkroad::smc::kArchitectureRecordSize[l], 0);
                    rec[0] = uint8_t(id); rec[1] = uint8_t(id >> 8);
                    body.insert(body.end(), rec.begin(), rec.end());
                }
            }
            body.push_back(0);
        }
        silkroad::smc::Architecture arch;
        std::string why;
        check::is_true(silkroad::smc::ParseArchitecture(Pk(0xb002, body), arch, why), "smc_arch_parse");
        const std::vector<uint16_t> ids = arch.ShardIds();
        check::is_true(ids == (std::vector<uint16_t>{3, 0x102}), "smc_arch_shard_ids");
        check::is_true(arch.lists[0].empty(), "smc_arch_empty_list");
        std::vector<uint8_t> cut(body.begin(), body.end() - 1);
        check::is_true(!silkroad::smc::ParseArchitecture(Pk(0xb002, cut), arch, why), "smc_arch_missing_terminator");
        auto extra = body; extra.push_back(0);
        check::is_true(!silkroad::smc::ParseArchitecture(Pk(0xb002, extra), arch, why), "smc_arch_trailing");
        check::is_true(silkroad::smc::BuildArchitectureRequest().opcode == 0x7002, "smc_arch_request");
    }
    done("test_smc_link_architecture");
    return 0;
}
