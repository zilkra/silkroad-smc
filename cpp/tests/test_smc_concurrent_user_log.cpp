// ConcurrentUserLog codec: the 0x7412 request bytes and the 0xb412 answer body
// (docs/plugins/ConcurrentUserLog.md; export lines cited in the codec).
#include "check.h"
#include "cli.h"
#include "plugins/concurrent_user_log_verbs.h"
#include "silkroad/smc/plugins/concurrent_user_log.h"

#include <cstdint>
#include <cstdlib>
#include <deque>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string Hex(const std::vector<uint8_t> &b) {
    static const char *kDigits = "0123456789abcdef";
    std::string s;
    for (uint8_t v : b) {
        s.push_back(kDigits[v >> 4]);
        s.push_back(kDigits[v & 0x0f]);
    }
    return s;
}

void PushU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

// One 38-byte record, written byte by byte: the bytes first, first+1, ... (hand-written, not codec output).
void PushRecord(std::vector<uint8_t> &b, uint8_t first) {
    for (uint8_t i = 0; i < 38; ++i) b.push_back(static_cast<uint8_t>(first + i));
}

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

namespace cul = silkroad::smc::concurrent_user_log;

void PushU32(std::vector<uint8_t> &b, uint32_t v) {
    for (int s = 0; s < 32; s += 8) b.push_back(static_cast<uint8_t>(v >> s));
}

// One record, written field by field from the retail layout: begin and end TIMESTAMP_STRUCTs, shard u16, users u32.
void PushTime(std::vector<uint8_t> &b, uint16_t year, uint16_t month, uint16_t day, uint16_t hour) {
    PushU16(b, year); PushU16(b, month); PushU16(b, day); PushU16(b, hour); PushU16(b, 0); PushU16(b, 0); PushU32(b, 0);
}
void PushLogRecord(std::vector<uint8_t> &b, uint16_t shard, uint32_t users) {
    PushTime(b, 2026, 1, 1, 0);
    PushTime(b, 2026, 1, 1, 1);
    PushU16(b, shard);
    PushU32(b, users);
}

std::vector<uint8_t> OneRowBody() {
    std::vector<uint8_t> b;
    PushU16(b, 3);       // header: the shard id of the request
    b.push_back(1);
    PushLogRecord(b, 3, 300);
    b.push_back(0);
    return b;
}

// [u16 shard][u8 period]: shard 2, period 3. The old reading wrote the period first.
void test_concurrent_user_log_build_golden() {
    const std::string begin = "2026-01-02 03:04:05";
    const std::string end = "2026-01-02 04:05:06";
    const silkroad::net::Packet p = cul::BuildGetConcurrentUserLog(2, cul::kPeriodMonth, begin, end);
    std::vector<uint8_t> want = {0x02, 0x00, 0x03, 0x13, 0x00};
    want.insert(want.end(), begin.begin(), begin.end());
    want.push_back(0x13);
    want.push_back(0x00);
    want.insert(want.end(), end.begin(), end.end());
    check::eq_u(p.opcode, 0x7412, "concurrent_user_log build opcode");
    check::eq(Hex(p.body), Hex(want), "concurrent_user_log build body");
    // all shards, per day: shard 0 first, then period 1
    const silkroad::net::Packet q = cul::BuildGetConcurrentUserLog(0, cul::kPeriodDay, "", "");
    check::eq(Hex(q.body), "00000100000000", "concurrent_user_log build all shards per day");
}

void test_concurrent_user_log_parse_record_fields() {
    cul::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(cul::ParseGetConcurrentUserLog(Pkt(0xb412, OneRowBody()), r, why), "concurrent_user_log parse golden");
    check::eq_u(r.shard_id, 3, "concurrent_user_log header is the shard id");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1, "concurrent_user_log rows");
    if (r.records.size() == 1) {
        const cul::LogRecord &row = r.records[0];
        check::eq_u(static_cast<unsigned>(row.begin.year), 2026, "concurrent_user_log begin year");
        check::eq_u(row.begin.hour, 0, "concurrent_user_log begin hour");
        check::eq_u(row.end.hour, 1, "concurrent_user_log end hour");
        check::eq_u(row.shard_id, 3, "concurrent_user_log row shard");
        check::eq_u(row.users, 300, "concurrent_user_log row users");
    }
}

// Retail reads ONE block: whatever follows its terminator is not a second block.
void test_concurrent_user_log_no_second_block() {
    std::vector<uint8_t> body = OneRowBody();
    body.push_back(1);
    PushLogRecord(body, 3, 1);
    body.push_back(0);
    cul::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(cul::ParseGetConcurrentUserLog(Pkt(0xb412, body), r, why), "concurrent_user_log extra block parses");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1, "concurrent_user_log extra block is not read");
}

void test_concurrent_user_log_parse_wrong_opcode() {
    cul::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(!cul::ParseGetConcurrentUserLog(Pkt(0x7412, OneRowBody()), r, why), "concurrent_user_log parse wrong opcode");
    check::is_true(!why.empty(), "concurrent_user_log wrong opcode reason");
}

// Every cut of the one-row body is refused (the answer ends only after the final flag).
void test_concurrent_user_log_parse_every_truncation_fails() {
    const std::vector<uint8_t> full = OneRowBody();
    for (size_t cut = 0; cut < full.size(); ++cut) {
        cul::GetConcurrentUserLogResult r;
        std::string why;
        check::is_true(!cul::ParseGetConcurrentUserLog(Pkt(0xb412, std::vector<uint8_t>(full.begin(), full.begin() + cut)), r, why),
                       "concurrent_user_log truncated body refused");
    }
}

void test_concurrent_user_log_parse_trailing_bytes_accepted() {
    std::vector<uint8_t> body = OneRowBody();
    body.push_back(0xff);
    cul::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(cul::ParseGetConcurrentUserLog(Pkt(0xb412, body), r, why), "concurrent_user_log trailing bytes accepted");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1, "concurrent_user_log trailing bytes rows");
}

struct Scripted : silkroad::net::ByteTransport {
    std::deque<uint8_t> rx;
    std::vector<uint8_t> sent;
    bool SendAll(const uint8_t *d, int n) override { sent.insert(sent.end(), d, d + n); return true; }
    bool RecvAll(uint8_t *d, int n) override {
        if (rx.size() < static_cast<size_t>(n)) return false;
        for (int i = 0; i < n; ++i) { d[i] = rx.front(); rx.pop_front(); }
        return true;
    }
    bool WaitReadable(int) override { return !rx.empty(); }
    void Close() override {}
};

// `log <shard> <period> ...`: the shard goes first on the wire, a period over 3 is refused before anything is sent.
void test_concurrent_user_log_verb_order() {
    silkroad::smc::concurrent_user_log::RegisterConcurrentUserLogVerbs();
    static Scripted t;
    silkroad::smc::SetSessionOpener([](const std::string &, unsigned, const std::string &, const std::string &, std::ostream &,
                                       const std::function<int(silkroad::smc::Link &)> &body) {
        silkroad::smc::Link::Options o;
        o.security_handshake = false;
        silkroad::smc::Link link(t, o);
        return body(link);
    });
#ifdef _WIN32
    _putenv_s("SMC_CUL_PASS", "pw");
#else
    setenv("SMC_CUL_PASS", "pw", 1);
#endif
    auto run = [&](std::vector<std::string> rest, std::string &text) {
        std::vector<std::string> w = {"smc", "--gm", "127.0.0.1:1", "--user", "op", "--pass-env", "SMC_CUL_PASS"};
        w.insert(w.end(), rest.begin(), rest.end());
        std::vector<char *> argv;
        for (auto &x : w) argv.push_back(x.data());
        std::ostringstream out;
        const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
        text = out.str();
        return rc;
    };
    std::string text;
    t.rx.clear(); t.sent.clear();
    silkroad::net::Packet answer = Pkt(0xb412, OneRowBody());
    const std::vector<uint8_t> frame = answer.Frame(nullptr, false);
    t.rx.insert(t.rx.end(), frame.begin(), frame.end());
    check::eq_u(static_cast<unsigned>(run({"concurrent-user-log", "log", "3", "1", "a", "b"}, text)), 0, "cul verb exit");
    // frame = [u16 size][u16 opcode][u16 sec]; body starts at 6: shard u16 = 3, period u8 = 1
    check::is_true(t.sent.size() >= 9 && t.sent[6] == 3 && t.sent[7] == 0 && t.sent[8] == 1, "cul verb sends shard then period");
    check::is_true(text.find("users 300") != std::string::npos, "cul verb prints the user count");
    t.sent.clear();
    check::eq_u(static_cast<unsigned>(run({"concurrent-user-log", "log", "3", "4", "a", "b"}, text)), 2, "cul verb refuses period 4");
    check::is_true(t.sent.empty(), "cul verb sends nothing for period 4");
    silkroad::smc::SetSessionOpener(nullptr);
}

} // namespace

int run_smc_concurrent_user_log_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_concurrent_user_log_build_golden(); done("test_concurrent_user_log_build_golden");
    test_concurrent_user_log_parse_record_fields(); done("test_concurrent_user_log_parse_record_fields");
    test_concurrent_user_log_no_second_block(); done("test_concurrent_user_log_no_second_block");
    test_concurrent_user_log_verb_order(); done("test_concurrent_user_log_verb_order");
    test_concurrent_user_log_parse_wrong_opcode(); done("test_concurrent_user_log_parse_wrong_opcode");
    test_concurrent_user_log_parse_every_truncation_fails(); done("test_concurrent_user_log_parse_every_truncation_fails");
    test_concurrent_user_log_parse_trailing_bytes_accepted(); done("test_concurrent_user_log_parse_trailing_bytes_accepted");
    return 0;
}
