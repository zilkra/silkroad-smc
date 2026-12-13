// SR_Statistics plugin codec: golden bytes for the request builder and layout/
// truncation cases for the answer parser. Golden bodies are written out by hand from the retail export
// SR_Statistics.dll lines cited at each test, never from SR_Statistics.md or the builder's own output.
#include "check.h"
#include "silkroad/smc/plugins/sr_statistics.h"
#include "text_safe.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

#define CHECK(c) check::is_true((c), "smc_sr_statistics: " #c)

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

bool Bytes(const silkroad::net::Packet &p, uint16_t op, const std::vector<uint8_t> &want) {
    return p.opcode == op && p.body == want;
}

std::vector<uint8_t> Cat(std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> out;
    for (const auto &p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

// [u16 len][bytes] -- FUN_1000f850 (SR_Statistics.dll FUN_1000f850).
std::vector<uint8_t> Str(const char *s) {
    const size_t n = std::strlen(s);
    std::vector<uint8_t> out = {static_cast<uint8_t>(n), 0x00};
    out.insert(out.end(), s, s + n);
    return out;
}

// A NUL-padded record field of a fixed width.
std::vector<uint8_t> Blob(const char *s, size_t n) {
    std::vector<uint8_t> out(n, 0x00);
    const size_t len = std::strlen(s);
    std::copy(s, s + std::min(len, n), out.begin());
    return out;
}

}  // namespace

int run_smc_sr_statistics_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    std::string why;

    // ---- builders -------------------------------------------------------------------------------
    // 0x4005 / SR_Statistics.dll -- [u8 kind], then the kind's tail. The switch has cases for
    // 2, 3, 4, 5, 7, 8, 10 and 0xd only; every other kind carries the single byte.
    {
        silkroad::smc::sr_statistics::StatisticsQuery q;
        q.kind = 1;
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005, {0x01}));
        q.kind = 2;   // one more byte
        q.distribution = 127;
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005, {0x02, 0x7f}));
        // FUN_10001c90 writes constants after the kind: 5 for kinds 3 and 5, 100 for kinds 4, 7 and 10
        q.kind = 3;   // [str date][u8 5]
        q.date1 = "2026-01-01";
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005,
                    Cat({{0x03}, Str("2026-01-01"), {0x05}})));
        q.kind = 4;
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005, {0x04, 0x64}));
        q.kind = 5;
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005, {0x05, 0x05}));
        q.kind = 7;
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005, {0x07, 0x64}));
        q.kind = 10;  // shares the 7 case
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005, {0x0a, 0x64}));
        q.kind = 8;   // two strings, no trailing byte
        q.date1 = "a";
        q.date2 = "b";
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005,
                    Cat({{0x08}, Str("a"), Str("b")})));
        q.kind = 0x0d;   // [u8 resolution][str][str]
        q.resolution = 60;
        CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(q), 0x4005,
                    Cat({{0x0d, 0x3c}, Str("a"), Str("b")})));
        // kinds with no case label carry the kind byte alone (has no case for them)
        for (uint8_t k : {static_cast<uint8_t>(1), static_cast<uint8_t>(6), static_cast<uint8_t>(9),
                          static_cast<uint8_t>(0x0b), static_cast<uint8_t>(0x19), static_cast<uint8_t>(0x0c)}) {
            silkroad::smc::sr_statistics::StatisticsQuery bare;
            bare.kind = k;
            bare.date1 = "ignored";
            bare.date2 = "ignored";
            CHECK(Bytes(silkroad::smc::sr_statistics::BuildStatisticsQuery(bare), 0x4005, {k}));
        }
        // a date that does not fit the u16 length prefix yields no packet
        const std::string huge(70000, 'a');
        silkroad::smc::sr_statistics::StatisticsQuery big;
        big.kind = 3;
        big.date1 = huge;
        CHECK(silkroad::smc::sr_statistics::BuildStatisticsQuery(big).opcode == 0);
    }
    done("test_smc_sr_statistics_build_query");

    // The record widths are the row buffer sizes of SR_ShardManager.exe FUN_00481080.
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(1)), 0x10u, "smc_sr_statistics: kind 1 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(2)), 0x0eu, "smc_sr_statistics: kind 2 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(3)), 0x2au, "smc_sr_statistics: kind 3 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(4)), 0x4bu, "smc_sr_statistics: kind 4 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(5)), 0x16u, "smc_sr_statistics: kind 5 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(6)), 0x44u, "smc_sr_statistics: kind 6 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(7)), 0x48u, "smc_sr_statistics: kind 7 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(8)), 8u, "smc_sr_statistics: kind 8 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(9)), 8u, "smc_sr_statistics: kind 9 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(10)), 0x88u, "smc_sr_statistics: kind 10 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(0x0b)), 9u, "smc_sr_statistics: kind b size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(0x0d)), 0x38u, "smc_sr_statistics: kind d size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(0x19)), 0x45u, "smc_sr_statistics: kind 19 size");
    check::eq_u(static_cast<unsigned>(silkroad::smc::sr_statistics::RecordSize(0x0c)), 0u, "smc_sr_statistics: uncased kind");
    done("test_smc_sr_statistics_record_sizes");

    // ---- parsers --------------------------------------------------------------------------------
    // 0x8005 / SR_Statistics.dll, then and the kind's loop.
    {
        silkroad::smc::sr_statistics::ReportResult res;
        // kind 1: [u8 more][16-byte record][u8 more]
        std::vector<uint8_t> rec16(16, 0x00);
        rec16[0] = 0x11;
        rec16[8] = 0x22;
        CHECK(silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, Cat({{0x01, 0x01, 0x01}, rec16, {0x00}})), res, why));
        check::eq_u(res.result, 1u, "smc_sr_statistics: 0x8005 result");
        CHECK(res.has_kind);
        check::eq_u(res.kind, 1u, "smc_sr_statistics: 0x8005 kind");
        check::eq_u(static_cast<unsigned>(res.rows.size()), 1u, "smc_sr_statistics: 0x8005 row count");
        if (res.rows.size() == 1) {
            check::eq_u(static_cast<unsigned>(res.rows[0].bytes.size()), 16u, "smc_sr_statistics: kind 1 record size");
            check::eq_u(res.rows[0].bytes[0], 0x11u, "smc_sr_statistics: kind 1 record byte 0");
            check::eq_u(res.rows[0].bytes[8], 0x22u, "smc_sr_statistics: kind 1 record byte 8");
        }
        // kind 2: the shard sends 14-byte records, [u8 begin][u8 end][u32 count] and 8 zero bytes; both rows must show
        CHECK(silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x02, 0x01}, {0x01, 0x05, 0x1f, 0x00, 0x00, 0x00}, std::vector<uint8_t>(8, 0x00), {0x01},
                             {0x06, 0x0a, 0x03, 0x00, 0x00, 0x00}, std::vector<uint8_t>(8, 0x00), {0x00}})),
            res, why));
        check::eq_u(static_cast<unsigned>(res.rows.size()), 2u, "smc_sr_statistics: kind 2 rows");
        CHECK(res.rows.size() == 2 && res.rows[1].bytes.size() == 14 && res.rows[1].bytes[0] == 0x06);
        // a body that holds a 6-byte client-sized row does not fit the shard's record and is refused with a reason
        why.clear();
        CHECK(!silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x02, 0x01}, {0x01, 0x05, 0x1f, 0x00, 0x00, 0x00}, {0x00}})), res, why));
        CHECK(why.find("14 bytes") != std::string::npos);
        // kind 3: no name; DecodeLastLogout reads two timestamps, two levels, two counts
        {
            std::vector<uint8_t> rec = {0xea, 0x07, 0x0b, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0,
                                        0xea, 0x07, 0x0c, 0x00, 0x01, 0x00, 0x0d, 0x00, 0x05, 0x00, 0x09, 0x00, 0, 0, 0, 0,
                                        0x01, 0x03, 0x02, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x00, 0x00};
            CHECK(silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, Cat({{0x01, 0x03, 0x01}, rec, {0x00}})), res, why));
            CHECK(res.rows.size() == 1 && res.rows[0].name.empty() && res.rows[0].bytes.size() == 0x2au);
            silkroad::smc::sr_statistics::LastLogoutRecord ll;
            CHECK(res.rows.size() == 1 && silkroad::smc::sr_statistics::DecodeLastLogout(res.rows[0], ll));
            check::eq(ll.begin_time, std::string("2026-11-24 00:00:00"), "smc_sr_statistics: kind 3 begin time");
            check::eq(ll.end_time, std::string("2026-12-01 13:05:09"), "smc_sr_statistics: kind 3 end time");
            check::eq_u(ll.begin_level, 1u, "smc_sr_statistics: kind 3 begin level");
            check::eq_u(ll.end_level, 3u, "smc_sr_statistics: kind 3 end level");
            check::eq_u(ll.logout_count, 2u, "smc_sr_statistics: kind 3 logout count");
            check::eq_u(ll.total_count, 30u, "smc_sr_statistics: kind 3 total count");
        }
        // kind 4: the shard sends 0x4b bytes (name, two levels, i64, one pad byte); both rows must show
        CHECK(silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x04, 0x01}, Blob("TopPlayer", 75), {0x01}, Blob("Second", 75), {0x00}})), res, why));
        CHECK(res.rows.size() == 2 && res.rows[0].name == "TopPlayer" && res.rows[1].name == "Second");
        CHECK(res.rows.size() == 2 && res.rows[0].bytes.size() == 0x4bu);
        // kind 0x19: the string follows the leading u32
        CHECK(silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x19, 0x01}, {0x07, 0x00, 0x00, 0x00}, Blob("Camp", 65), {0x00}})), res, why));
        CHECK(res.rows.size() == 1 && res.rows[0].name == "Camp");
        // kind 0x0d: a 56-byte record
        CHECK(silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x0d, 0x01}, std::vector<uint8_t>(0x38, 0x00), {0x00}})), res, why));
        CHECK(res.rows.size() == 1 && res.rows[0].bytes.size() == 0x38u);
        // a kind with no case label: retail reads nothing after the kind byte and leaves the list empty
        CHECK(silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, {0x01, 0x0c}), res, why));
        CHECK(res.has_kind && res.kind == 0x0c && res.rows.empty());
        CHECK(silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, {0x01, 0x0c, 0xaa, 0xbb}), res, why));
        CHECK(res.rows.empty());
        // trailing bytes after the last zero flag are ignored
        CHECK(silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, Cat({{0x01, 0x01, 0x01}, rec16, {0x00, 0x99, 0x98}})),
                                              res, why));
        check::eq_u(static_cast<unsigned>(res.rows.size()), 1u, "smc_sr_statistics: trailing bytes");
    }
    done("test_smc_sr_statistics_parse_report");

    // result == 2 is the failure tail: one error code byte, and the handler returns.
    {
        silkroad::smc::sr_statistics::ReportResult res;
        CHECK(silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, {0x02, 0x05}), res, why));
        check::eq_u(res.result, 2u, "smc_sr_statistics: failure result");
        check::eq_u(res.error_code, 5u, "smc_sr_statistics: failure error code");
        CHECK(!res.has_kind);
        CHECK(res.rows.empty());
        CHECK(silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, {0x02, 0x05, 0xaa}), res, why));
    }
    done("test_smc_sr_statistics_parse_failure");

    // Truncation of a fixed field is refused; retail reads every one of them.
    {
        silkroad::smc::sr_statistics::ReportResult res;
        CHECK(!silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, {}), res, why));
        CHECK(!silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, {0x02}), res, why));
        CHECK(!silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, {0x01}), res, why));
        CHECK(!silkroad::smc::sr_statistics::ParseReport(Pkt(0x8005, {0x01, 0x01}), res, why));   // no more flag
        CHECK(!silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x01, 0x01}, std::vector<uint8_t>(15, 0x00)})), res, why));   // record cut short
        CHECK(!silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x01, 0x01}, std::vector<uint8_t>(16, 0x00)})), res, why));   // terminator missing
        CHECK(!silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x02, 0x01}, std::vector<uint8_t>(14, 0x00)})), res, why));   // terminator missing
        // a second record cut short
        CHECK(!silkroad::smc::sr_statistics::ParseReport(
            Pkt(0x8005, Cat({{0x01, 0x02, 0x01}, std::vector<uint8_t>(14, 0x00), {0x01},
                             std::vector<uint8_t>(13, 0x00)})),
            res, why));
    }
    done("test_smc_sr_statistics_parse_truncated");

    // The text retail prints for a 0x8005 error code (SR_Statistics.dll FUN_100040c0 jump table).
    check::eq(silkroad::smc::sr_statistics::ReportErrorText(4), std::string("cannot find target"), "smc_sr_statistics: error 4");
    check::eq(silkroad::smc::sr_statistics::ReportErrorText(7), std::string("db query failed"), "smc_sr_statistics: error 7");
    check::eq(silkroad::smc::sr_statistics::ReportErrorText(10), std::string("invalid Error Code(10)"), "smc_sr_statistics: error 10");
    done("test_smc_sr_statistics_error_text");

    // 0xb203 / console-session.md c3: [u8 02][u16 body][u16 opcode].
    {
        silkroad::smc::sr_statistics::RelayError f;
        CHECK(silkroad::smc::sr_statistics::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x05, 0x40}), f, why));
        check::eq_u(f.body_id, 7u, "smc_sr_statistics: 0xb203 body id");
        check::eq_u(f.opcode, 0x4005u, "smc_sr_statistics: 0xb203 inner opcode");
        CHECK(!silkroad::smc::sr_statistics::ParseRelayError(Pkt(0xb203, {}), f, why));
        CHECK(!silkroad::smc::sr_statistics::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x05}), f, why));
        CHECK(!silkroad::smc::sr_statistics::ParseRelayError(Pkt(0xb203, {0x01, 0x07, 0x00, 0x05, 0x40}), f, why));
        CHECK(!silkroad::smc::sr_statistics::ParseRelayError(Pkt(0x8005, {0x02, 0x07, 0x00, 0x05, 0x40}), f, why));
        CHECK(silkroad::smc::sr_statistics::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x05, 0x40, 0xff}), f, why));
    }
    done("test_smc_sr_statistics_parse_relay_failure");

    // Wrong opcode is refused with a reason for the report parser too.
    {
        silkroad::smc::sr_statistics::ReportResult res;
        why.clear();
        CHECK(!silkroad::smc::sr_statistics::ParseReport(Pkt(0x8004, {0x01, 0x01}), res, why) && !why.empty());
    }
    done("test_smc_sr_statistics_parse_wrong_opcode");

    // Server text printed in human-readable mode is neutralised (the 0x8005 name column is server data).
    {
        const std::string n = silkroad::smc::SafeText("\x1b[31mBad\x7f");
        check::eq(n, "\\x1b[31mBad\\x7f", "smc_sr_statistics: SafeText");
    }
    done("test_smc_sr_statistics_safe_text");

    return 0;
}
