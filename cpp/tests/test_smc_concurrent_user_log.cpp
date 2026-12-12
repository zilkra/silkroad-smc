// ConcurrentUserLog codec: the 0x7412 request bytes and the 0xb412 answer body
// (docs/plugins/ConcurrentUserLog.md; export lines cited in the codec).
#include "check.h"
#include "silkroad/smc/plugins/concurrent_user_log.h"

#include <cstdint>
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

// A complete 0xb412 body, laid out per ConcurrentUserLog.dll: header u16, [flag 1, record[38],
// flag 0] for the per-shard block, then [flag 1, record[38], flag 0] for the per-period block.
std::vector<uint8_t> FullBody() {
    std::vector<uint8_t> b;
    PushU16(b, 0);              // header: 0 -> the per-shard block follows
    b.push_back(1);             // per-shard more
    PushRecord(b, 1);           // 38 bytes
    b.push_back(0);             // end of the per-shard block
    b.push_back(1);             // per-period more
    PushRecord(b, 101);         // 38 bytes
    b.push_back(0);             // end of the per-period block
    return b;
}

void test_concurrent_user_log_build_golden() {
    const std::string begin = "2026-01-02 03:04:05";
    const std::string end = "2026-01-02 04:05:06";
    const silkroad::net::Packet p = silkroad::smc::concurrent_user_log::BuildGetConcurrentUserLog(2, 3, begin, end);

    std::vector<uint8_t> want = {0x02, 0x00, 0x03, 0x13, 0x00};
    want.insert(want.end(), begin.begin(), begin.end());
    want.push_back(0x13);
    want.push_back(0x00);
    want.insert(want.end(), end.begin(), end.end());

    check::eq_u(p.opcode, 0x7412, "concurrent_user_log build opcode");
    check::eq(Hex(p.body), Hex(want), "concurrent_user_log build body");
}

void test_concurrent_user_log_parse_golden() {
    silkroad::smc::concurrent_user_log::GetConcurrentUserLogResult r;
    std::string why;
    const bool ok = silkroad::smc::concurrent_user_log::ParseGetConcurrentUserLog(Pkt(0xb412, FullBody()), r, why);
    check::is_true(ok, "concurrent_user_log parse golden");
    check::eq(why, "", "concurrent_user_log parse golden reason");
    check::eq_u(r.header, 0, "concurrent_user_log header");
    check::eq_u(static_cast<unsigned>(r.shards.size()), 1, "concurrent_user_log shard rows");
    check::eq_u(static_cast<unsigned>(r.periods.size()), 1, "concurrent_user_log period rows");
    if (r.shards.size() == 1 && r.periods.size() == 1) {
        check::eq_u(r.shards[0].record.raw[0], 1, "concurrent_user_log shard raw[0]");
        check::eq_u(r.shards[0].record.raw[37], 38, "concurrent_user_log shard raw[37]");
        check::eq_u(r.periods[0].record.raw[0], 101, "concurrent_user_log period raw[0]");
        check::eq_u(r.periods[0].record.raw[37], 138, "concurrent_user_log period raw[37]");
    }
}

void test_concurrent_user_log_parse_without_shard_block() {
    std::vector<uint8_t> body;
    PushU16(body, 1);           // header != 0: the per-shard block is skipped
    body.push_back(0);          // per-period more: no rows
    silkroad::smc::concurrent_user_log::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(silkroad::smc::concurrent_user_log::ParseGetConcurrentUserLog(Pkt(0xb412, body), r, why),
                   "concurrent_user_log parse header != 0");
    check::eq_u(static_cast<unsigned>(r.shards.size()), 0, "concurrent_user_log header != 0 shard rows");
    check::eq_u(static_cast<unsigned>(r.periods.size()), 0, "concurrent_user_log header != 0 period rows");
}

void test_concurrent_user_log_parse_wrong_opcode() {
    silkroad::smc::concurrent_user_log::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(!silkroad::smc::concurrent_user_log::ParseGetConcurrentUserLog(Pkt(0x7412, FullBody()), r, why),
                   "concurrent_user_log parse wrong opcode");
    check::is_true(!why.empty(), "concurrent_user_log wrong opcode reason");
}

void test_concurrent_user_log_parse_every_truncation_fails() {
    const std::vector<uint8_t> full = FullBody();
    // The one cut that is a complete answer: right after the per-shard block (header 2 + flag 1 + record 38 +
    // flag 1). The retail GlobalManager sends exactly that for header 0 (live check 2026-12-11).
    const size_t shard_block_end = 2 + 1 + 38 + 1;
    int accepted = 0;
    for (size_t cut = 0; cut < full.size(); ++cut) {
        silkroad::smc::concurrent_user_log::GetConcurrentUserLogResult r;
        std::string why;
        if (silkroad::smc::concurrent_user_log::ParseGetConcurrentUserLog(
                Pkt(0xb412, std::vector<uint8_t>(full.begin(), full.begin() + cut)), r, why)) {
            ++accepted;
            check::eq_u(static_cast<unsigned>(cut), static_cast<unsigned>(shard_block_end),
                        "concurrent_user_log only the per-shard block end is a complete cut");
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 1, "concurrent_user_log truncated bodies accepted");
}

// Live finding: for header 0 the retail answer has no per-period block (ends after the per-shard block).
void test_concurrent_user_log_parse_header0_without_period_block() {
    std::vector<uint8_t> body;
    PushU16(body, 0);
    body.push_back(1);
    PushRecord(body, 1);
    body.push_back(0);
    silkroad::smc::concurrent_user_log::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(silkroad::smc::concurrent_user_log::ParseGetConcurrentUserLog(Pkt(0xb412, body), r, why),
                   "concurrent_user_log header 0 without period block");
    check::eq_u(static_cast<unsigned>(r.shards.size()), 1, "concurrent_user_log header 0 shard rows");
    check::eq_u(static_cast<unsigned>(r.periods.size()), 0, "concurrent_user_log header 0 period rows");
}

// Retail reads only what the handler consumes: bytes after the period block are ignored.
void test_concurrent_user_log_parse_trailing_bytes_accepted() {
    std::vector<uint8_t> body = FullBody();
    body.push_back(0xff);
    body.push_back(0xee);
    silkroad::smc::concurrent_user_log::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(silkroad::smc::concurrent_user_log::ParseGetConcurrentUserLog(Pkt(0xb412, body), r, why),
                   "concurrent_user_log parse trailing bytes accepted");
    check::eq_u(static_cast<unsigned>(r.periods.size()), 1, "concurrent_user_log trailing bytes period rows");
}

// A row is exactly 38 bytes between the flags: a second row follows the first with no date-time between.
void test_concurrent_user_log_two_rows_are_38_bytes_apart() {
    std::vector<uint8_t> b;
    PushU16(b, 1);              // header != 0: no per-shard block
    b.push_back(1);
    PushRecord(b, 1);
    b.push_back(1);
    PushRecord(b, 51);
    b.push_back(0);
    silkroad::smc::concurrent_user_log::GetConcurrentUserLogResult r;
    std::string why;
    check::is_true(silkroad::smc::concurrent_user_log::ParseGetConcurrentUserLog(Pkt(0xb412, b), r, why),
                   "concurrent_user_log two rows parse");
    check::eq_u(static_cast<unsigned>(r.periods.size()), 2, "concurrent_user_log two rows count");
    if (r.periods.size() == 2) check::eq_u(r.periods[1].record.raw[0], 51, "concurrent_user_log second row raw[0]");
}

} // namespace

int run_smc_concurrent_user_log_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_concurrent_user_log_build_golden(); done("test_concurrent_user_log_build_golden");
    test_concurrent_user_log_parse_golden(); done("test_concurrent_user_log_parse_golden");
    test_concurrent_user_log_parse_without_shard_block(); done("test_concurrent_user_log_parse_without_shard_block");
    test_concurrent_user_log_parse_wrong_opcode(); done("test_concurrent_user_log_parse_wrong_opcode");
    test_concurrent_user_log_parse_every_truncation_fails(); done("test_concurrent_user_log_parse_every_truncation_fails");
    test_concurrent_user_log_parse_trailing_bytes_accepted(); done("test_concurrent_user_log_parse_trailing_bytes_accepted");
    test_concurrent_user_log_parse_header0_without_period_block(); done("test_concurrent_user_log_parse_header0_without_period_block");
    test_concurrent_user_log_two_rows_are_38_bytes_apart(); done("test_concurrent_user_log_two_rows_are_38_bytes_apart");
    return 0;
}
