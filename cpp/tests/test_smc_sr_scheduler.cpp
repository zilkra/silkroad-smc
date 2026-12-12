// SR_Scheduler plugin codec: golden bytes for every builder and layout/truncation
// cases for every parser. Golden bodies are written out by hand from the retail export SR_Scheduler.dll
// lines cited at each test, never from SR_Scheduler.md or the builder's own output.
#include "check.h"
#include "silkroad/smc/plugins/sr_scheduler.h"
#include "text_safe.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

#define CHECK(c) check::is_true((c), "smc_sr_scheduler: " #c)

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

std::vector<uint8_t> U16v(uint16_t v) { return {static_cast<uint8_t>(v), static_cast<uint8_t>(v >> 8)}; }

std::vector<uint8_t> U32v(uint32_t v) {
    return {static_cast<uint8_t>(v), static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v >> 16),
            static_cast<uint8_t>(v >> 24)};
}

// [u16 len][bytes] -- FUN_10007f50 (SR_Scheduler.dll FUN_10007f50).
std::vector<uint8_t> Str(const char *s) {
    const size_t n = std::strlen(s);
    std::vector<uint8_t> out = {static_cast<uint8_t>(n), 0x00};
    out.insert(out.end(), s, s + n);
    return out;
}

// A fixed-size NUL-padded character buffer (the 0x8019 record's char[124] / char[2000]).
std::vector<uint8_t> Fixed(const char *s, size_t n) {
    std::vector<uint8_t> out(n, 0x00);
    const size_t len = std::strlen(s);
    std::copy(s, s + std::min(len, n), out.begin());
    return out;
}

}  // namespace

int run_smc_sr_scheduler_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    std::string why;

    // ---- builders: one golden-bytes test per builder -------------------------------------------
    // 0x4019 / SR_Scheduler.dll: six appends = body id, inner opcode, then FOUR payload fields
    // (CAPTURE_GATED, all u32 here).
    {
        silkroad::smc::sr_scheduler::ScheduleCreateRequest req;
        req.define_index = 5;
        req.field3 = 0x11223344u;
        req.field4 = 7;
        CHECK(Bytes(silkroad::smc::sr_scheduler::BuildScheduleCreate(req), 0x4019,
                    Cat({U32v(0), U32v(5), U32v(0x11223344u), U32v(7)})));
        CHECK(Bytes(silkroad::smc::sr_scheduler::BuildScheduleCreate(silkroad::smc::sr_scheduler::ScheduleCreateRequest{}), 0x4019,
                    Cat({U32v(0), U32v(0), U32v(0), U32v(0)})));
    }
    done("test_smc_sr_scheduler_build_create");

    // 0x401b / SR_Scheduler.dll: [u8 f1][u32 f2][u32 scheduleIndex][u32 f4].
    {
        silkroad::smc::sr_scheduler::ScheduleUpdateRequest req;
        req.field1 = 1;
        req.field2 = 0;
        req.schedule_index = 9;
        req.field4 = 0x0a0b0c0du;
        CHECK(Bytes(silkroad::smc::sr_scheduler::BuildScheduleUpdate(req), 0x401b,
                    Cat({{0x01}, U32v(0), U32v(9), U32v(0x0a0b0c0du)})));
    }
    done("test_smc_sr_scheduler_build_update");

    // 0x401a / SR_Scheduler.dll: the definition index only.
    CHECK(Bytes(silkroad::smc::sr_scheduler::BuildScheduleList(0x1234), 0x401a, {0x34, 0x12, 0x00, 0x00}));
    done("test_smc_sr_scheduler_build_list");

    // 0x4020 / SR_Scheduler.dll FUN_10007f50: opcode, then FUN_10007f50 x2 => [u16 len]begin[end].
    CHECK(Bytes(silkroad::smc::sr_scheduler::BuildScheduleLog("2026-01-01 00:00:00", "2026-02-01 00:00:00"), 0x4020,
                Cat({Str("2026-01-01 00:00:00"), Str("2026-02-01 00:00:00")})));
    {
        const std::string huge(70000, 'a');
        CHECK(silkroad::smc::sr_scheduler::BuildScheduleLog(huge, "x").opcode == 0);
        CHECK(silkroad::smc::sr_scheduler::BuildScheduleLog("x", huge).opcode == 0);
    }
    done("test_smc_sr_scheduler_build_log");

    // ---- parsers: layout, truncation, trailing bytes --------------------------------------------
    // 0x8019 / SR_Scheduler.dll: [u8 result][u32 count][u8 more] { [u32 idx][124 name][2000 desc][u8] }.
    {
        silkroad::smc::sr_scheduler::DefineListResult res;
        const std::vector<uint8_t> rec1 = Cat({U32v(3), Fixed("nightly", 124), Fixed("every night", 2000)});
        const std::vector<uint8_t> rec2 = Cat({U32v(0x10), Fixed("", 124), Fixed("", 2000)});
        CHECK(silkroad::smc::sr_scheduler::ParseDefineList(
            Pkt(0x8019, Cat({{0x01}, U32v(2), {0x01}, rec1, {0x01}, rec2, {0x00}})), res, why));
        check::eq_u(static_cast<unsigned>(res.rows.size()), 2u, "smc_sr_scheduler: 0x8019 row count");
        check::eq_u(res.result, 1u, "smc_sr_scheduler: 0x8019 leading byte");
        check::eq_u(res.count, 2u, "smc_sr_scheduler: 0x8019 count");
        if (res.rows.size() == 2) {
            check::eq_u(res.rows[0].index, 3u, "smc_sr_scheduler: 0x8019 index");
            check::eq(res.rows[0].name, "nightly", "smc_sr_scheduler: 0x8019 name");
            check::eq(res.rows[0].description, "every night", "smc_sr_scheduler: 0x8019 description");
            check::eq_u(res.rows[1].index, 0x10u, "smc_sr_scheduler: 0x8019 second index");
            check::eq(res.rows[1].name, "", "smc_sr_scheduler: 0x8019 empty name");
        }
        // an empty list (more == 0) is valid
        CHECK(silkroad::smc::sr_scheduler::ParseDefineList(Pkt(0x8019, Cat({{0x00}, U32v(0), {0x00}})), res, why));
        CHECK(res.rows.empty());
        // trailing bytes after the last zero flag are ignored, as retail stops reading
        CHECK(silkroad::smc::sr_scheduler::ParseDefineList(Pkt(0x8019, Cat({{0x01}, U32v(0), {0x00}, {0xaa, 0xbb}})), res,
                                                why));
        CHECK(res.rows.empty());
        // a 124-byte name without a NUL keeps all 124 bytes
        const std::vector<uint8_t> full(124, 'z');
        CHECK(silkroad::smc::sr_scheduler::ParseDefineList(
            Pkt(0x8019, Cat({{0x01}, U32v(1), {0x01}, U32v(1), full, Fixed("d", 2000), {0x00}})), res, why));
        CHECK(res.rows.size() == 1 && res.rows[0].name.size() == 124);
    }
    done("test_smc_sr_scheduler_parse_define_list");

    // 0x801a / SR_Scheduler.dll: exactly two 1-byte reads.
    {
        silkroad::smc::sr_scheduler::ScheduleListResult res;
        CHECK(silkroad::smc::sr_scheduler::ParseScheduleList(Pkt(0x801a, {0x05, 0x06}), res, why));
        check::eq_u(res.field1, 5u, "smc_sr_scheduler: 0x801a field1");
        check::eq_u(res.field2, 6u, "smc_sr_scheduler: 0x801a field2");
        CHECK(silkroad::smc::sr_scheduler::ParseScheduleList(Pkt(0x801a, {0x05, 0x06, 0xff}), res, why));
    }
    done("test_smc_sr_scheduler_parse_schedule_list");

    // 0x801b: the handler was never decompiled -- the body is kept verbatim.
    {
        silkroad::smc::sr_scheduler::RawResult raw;
        const std::vector<uint8_t> body = {0xde, 0xad, 0xbe, 0xef};
        CHECK(silkroad::smc::sr_scheduler::ParseActionResult(Pkt(0x801b, body), raw, why) && raw.body == body);
        CHECK(silkroad::smc::sr_scheduler::ParseActionResult(Pkt(0x801b, {}), raw, why) && raw.body.empty());
    }
    done("test_smc_sr_scheduler_parse_action_result");

    // 0x8020 result != 1: retail walks no rows, success after the two header bytes.
    {
        silkroad::smc::sr_scheduler::LogResult res;
        CHECK(silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, Cat({{0x00, 0x01}, {0xde, 0xad}})), res, why));
        check::eq_u(static_cast<unsigned>(res.rows.size()), 0u, "smc_sr_scheduler: 0x8020 result 0 rows");
    }
    // 0x8020 / SR_Scheduler.dll.
    {
        silkroad::smc::sr_scheduler::LogResult res;
        const std::vector<uint8_t> rec = Cat({U32v(7), Str("GameServer"), U32v(0x226), Str("nightly"), U32v(4),
                                              Str("daily"), std::vector<uint8_t>(16, 0x11)});
        CHECK(silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, Cat({{0x01, 0x01}, rec, {0x00}})), res, why));
        check::eq_u(res.result, 1u, "smc_sr_scheduler: 0x8020 result");
        check::eq_u(static_cast<unsigned>(res.rows.size()), 1u, "smc_sr_scheduler: 0x8020 row count");
        if (res.rows.size() == 1) {
            check::eq_u(res.rows[0].log_index, 7u, "smc_sr_scheduler: 0x8020 log index");
            check::eq(res.rows[0].server_type, "GameServer", "smc_sr_scheduler: 0x8020 server type");
            check::eq_u(res.rows[0].server_body_id, 0x226u, "smc_sr_scheduler: 0x8020 body id");
            check::eq(res.rows[0].define_name, "nightly", "smc_sr_scheduler: 0x8020 define name");
            check::eq_u(res.rows[0].schedule_index, 4u, "smc_sr_scheduler: 0x8020 schedule index");
            check::eq(res.rows[0].occurrence_type, "daily", "smc_sr_scheduler: 0x8020 occurrence type");
            check::eq_u(res.rows[0].occurrence_time[0], 0x11u, "smc_sr_scheduler: 0x8020 time byte 0");
            check::eq_u(res.rows[0].occurrence_time[15], 0x11u, "smc_sr_scheduler: 0x8020 time byte 15");
        }
        // result != 1 is a failure but still a well-formed answer
        CHECK(silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, {0x02, 0x00}), res, why));
        check::eq_u(res.result, 2u, "smc_sr_scheduler: 0x8020 failure result");
        CHECK(res.rows.empty());
        // trailing bytes after the final zero flag are ignored
        CHECK(silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, Cat({{0x01, 0x01}, rec, {0x00, 0x99}})), res, why));
        check::eq_u(static_cast<unsigned>(res.rows.size()), 1u, "smc_sr_scheduler: 0x8020 trailing rows");
        // an empty string is legal (FUN_10007a50 clears the string on a zero length)
        CHECK(silkroad::smc::sr_scheduler::ParseLogList(
            Pkt(0x8020, Cat({{0x01, 0x01}, U32v(1), Str(""), U32v(2), Str(""), U32v(3), Str(""),
                             std::vector<uint8_t>(16, 0x22), {0x00}})),
            res, why));
        CHECK(res.rows.size() == 1 && res.rows[0].server_type.empty());
    }
    done("test_smc_sr_scheduler_parse_log");

    // 0xb203 / console-session.md c3: [u8 02][u16 body][u16 opcode].
    {
        silkroad::smc::sr_scheduler::RelayError f;
        CHECK(silkroad::smc::sr_scheduler::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x19, 0x40}), f, why));
        check::eq_u(f.body_id, 7u, "smc_sr_scheduler: 0xb203 body id");
        check::eq_u(f.opcode, 0x4019u, "smc_sr_scheduler: 0xb203 inner opcode");
        CHECK(silkroad::smc::sr_scheduler::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x19, 0x40, 0x00}), f, why));
    }
    done("test_smc_sr_scheduler_parse_relay_failure");

    // Truncation of every fixed field is refused.
    {
        silkroad::smc::sr_scheduler::DefineListResult defs;
        CHECK(!silkroad::smc::sr_scheduler::ParseDefineList(Pkt(0x8019, {}), defs, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseDefineList(Pkt(0x8019, {0x01}), defs, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseDefineList(Pkt(0x8019, Cat({{0x01}, U32v(0)})), defs, why));
        // a record cut inside the name / description
        CHECK(!silkroad::smc::sr_scheduler::ParseDefineList(
            Pkt(0x8019, Cat({{0x01}, U32v(1), {0x01}, U32v(1), Fixed("n", 124)})), defs, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseDefineList(
            Pkt(0x8019, Cat({{0x01}, U32v(1), {0x01}, U32v(1), Fixed("n", 124), Fixed("d", 1999)})), defs, why));
        // the record's trailing flag is missing
        CHECK(!silkroad::smc::sr_scheduler::ParseDefineList(
            Pkt(0x8019, Cat({{0x01}, U32v(1), {0x01}, U32v(1), Fixed("n", 124), Fixed("d", 2000)})), defs, why));

        silkroad::smc::sr_scheduler::ScheduleListResult list;
        CHECK(!silkroad::smc::sr_scheduler::ParseScheduleList(Pkt(0x801a, {}), list, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseScheduleList(Pkt(0x801a, {0x05}), list, why));

        silkroad::smc::sr_scheduler::LogResult log;
        CHECK(!silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, {}), log, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, {0x01}), log, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, {0x01, 0x01}), log, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, Cat({{0x01, 0x01}, U32v(1), Str("a")})), log, why));
        // a string length past the end of the body
        CHECK(!silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8020, Cat({{0x01, 0x01}, U32v(1), {0x05, 0x00, 'a', 'b'}})),
                                               log, why));
        // the 16-byte time cut short
        CHECK(!silkroad::smc::sr_scheduler::ParseLogList(
            Pkt(0x8020, Cat({{0x01, 0x01}, U32v(1), Str("s"), U32v(2), Str("d"), U32v(3), Str("o"),
                             std::vector<uint8_t>(15, 0x00)})),
            log, why));
        // the record's trailing flag is missing
        CHECK(!silkroad::smc::sr_scheduler::ParseLogList(
            Pkt(0x8020, Cat({{0x01, 0x01}, U32v(1), Str("s"), U32v(2), Str("d"), U32v(3), Str("o"),
                             std::vector<uint8_t>(16, 0x00)})),
            log, why));

        silkroad::smc::sr_scheduler::RelayError f;
        CHECK(!silkroad::smc::sr_scheduler::ParseRelayError(Pkt(0xb203, {}), f, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x19}), f, why));
        CHECK(!silkroad::smc::sr_scheduler::ParseRelayError(Pkt(0xb203, {0x01, 0x07, 0x00, 0x19, 0x40}), f, why));
    }
    done("test_smc_sr_scheduler_parse_truncated");

    // Every parser refuses a different opcode with a reason.
    {
        why.clear();
        silkroad::smc::sr_scheduler::DefineListResult defs;
        silkroad::smc::sr_scheduler::ScheduleListResult list;
        silkroad::smc::sr_scheduler::RawResult raw;
        silkroad::smc::sr_scheduler::LogResult log;
        CHECK(!silkroad::smc::sr_scheduler::ParseDefineList(Pkt(0x801a, {0x00, 0x00}), defs, why) && !why.empty());
        why.clear();
        CHECK(!silkroad::smc::sr_scheduler::ParseScheduleList(Pkt(0x8019, {0x00, 0x00}), list, why) && !why.empty());
        why.clear();
        CHECK(!silkroad::smc::sr_scheduler::ParseActionResult(Pkt(0x8019, {}), raw, why) && !why.empty());
        why.clear();
        CHECK(!silkroad::smc::sr_scheduler::ParseLogList(Pkt(0x8019, {}), log, why) && !why.empty());
        why.clear();
        silkroad::smc::sr_scheduler::RelayError f;
        CHECK(!silkroad::smc::sr_scheduler::ParseRelayError(Pkt(0x8005, {}), f, why) && !why.empty());
    }
    done("test_smc_sr_scheduler_parse_wrong_opcode");

    return 0;
}
