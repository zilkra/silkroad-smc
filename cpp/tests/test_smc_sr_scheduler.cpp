// SR_Scheduler plugin codec: golden bytes for every builder and layout/truncation
// cases for every parser. Golden bodies are written out by hand from the retail layout of SR_Scheduler.dll
// cited at each test, never from SR_Scheduler.md or the builder's own output.
#include "check.h"
#include "cli.h"
#include "plugins/sr_scheduler_verbs.h"
#include "silkroad/smc/plugins/sr_scheduler.h"
#include "text_safe.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <sstream>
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

// Runs the console with an opener that only counts the connections (the verb body never runs).
int RunConsole(const std::vector<std::string> &words, int &connects) {
    silkroad::smc::SetSessionOpener([&connects](const std::string &, unsigned, const std::string &, const std::string &,
                                                std::ostream &, const std::function<int(silkroad::smc::Link &)> &) {
        ++connects;
        return 0;
    });
    std::vector<std::string> store = {"smc", "--gm", "127.0.0.1:15779", "--user", "op", "--pass-env", "SMC_SCHED_TEST_PASS"};
    store.insert(store.end(), words.begin(), words.end());
    std::vector<char *> argv;
    for (auto &w : store) argv.push_back(w.data());
    std::ostringstream out;
    const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
    silkroad::smc::SetSessionOpener(nullptr);
    return rc;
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
    // 0x4019 / SR_Scheduler.dll LAB_100033c0: the body id and the opcode only, no payload.
    {
        const silkroad::net::Packet p = silkroad::smc::sr_scheduler::BuildScheduleDefineList();
        CHECK(p.opcode == 0x4019 && p.body.empty());
    }
    done("test_smc_sr_scheduler_build_define_list");

    // 0x401b action 0 / SR_Scheduler.dll FUN_10002fa0: [u8 0][u32 define][u32 0][0x913 record]. The record is
    // written here offset by offset (FUN_100034e0); the caller's schedule_index and define_index are overridden.
    {
        namespace ss = silkroad::smc::sr_scheduler;
        ss::ScheduleRecord rec;
        rec.schedule_index = 99;      // sent as 0
        rec.define_index = 77;        // sent as the argument
        rec.start = ss::ScheduleTime{2026, 1, 2, 7, 8, 9, 0};   // hour/minute/second are cleared (type 1)
        rec.end = ss::ScheduleTime{2026, 12, 31, 0, 0, 0, 0};
        rec.type = 1;
        rec.day_of_week = 2;
        rec.day = 3;
        rec.week = 4;
        rec.month = 5;
        rec.start_hour = 6;
        rec.start_minute = 7;
        rec.start_second = 8;
        rec.duration_seconds = 3600;
        rec.repeat_minutes = 11;
        rec.active_minutes = 22;
        CHECK(ss::SetParamText(rec, "p"));
        CHECK(ss::SetDescriptionText(rec, "d"));
        const std::vector<uint8_t> want = Cat({
            {0x00}, U32v(5), U32v(0),                                        // action, define, schedule
            U32v(0), U32v(5),                                                // +0x00 schedule, +0x04 define
            U16v(2026), U16v(1), U16v(2), U16v(0), U16v(0), U16v(0), U32v(0),        // +0x08 start
            U16v(2026), U16v(12), U16v(31), U16v(0), U16v(0), U16v(0), U32v(0),      // +0x18 end
            U32v(1), U32v(0),                                                // +0x28 type, +0x2c type data
            {2, 3, 4, 5, 6, 7, 8},                                           // +0x30 weekday, day, week, month, h, m, s
            U32v(3600), U32v(11), U32v(22),                                  // +0x37 duration, +0x3b repeat, +0x3f active
            Fixed("p", 256), Fixed("d", 2000)});                             // +0x43, +0x143
        CHECK(want.size() == 9 + 0x913);
        std::string why2;
        CHECK(Bytes(ss::BuildScheduleCreate(5, rec, &why2), 0x401b, want));
        // a record the console would refuse gives no message and says why
        rec.duration_seconds = 0;
        CHECK(ss::BuildScheduleCreate(5, rec, &why2).opcode == 0);
        CHECK(why2.find("Duration") != std::string::npos);
    }
    done("test_smc_sr_scheduler_build_create");

    // 0x401b action 1 / SR_Scheduler.dll FUN_10003c60: [u8 1][u32 define][u32 schedule][0x913 zero bytes].
    CHECK(Bytes(silkroad::smc::sr_scheduler::BuildScheduleDelete(5, 9), 0x401b,
                Cat({{0x01}, U32v(5), U32v(9), std::vector<uint8_t>(0x913, 0x00)})));
    done("test_smc_sr_scheduler_build_delete");

    // The console's rules (FUN_10001fa0): each missing value of a type is refused, an extra one is not needed.
    {
        namespace ss = silkroad::smc::sr_scheduler;
        const auto base = [](uint32_t type) {
            ss::ScheduleRecord r;
            r.type = type;
            r.duration_seconds = 60;
            r.type_data = 1; r.day_of_week = 1; r.day = 1; r.week = 1; r.month = 1; r.repeat_minutes = 1; r.active_minutes = 1;
            return r;
        };
        std::string w;
        for (uint32_t type = 1; type <= 10; ++type) {
            ss::ScheduleRecord ok = base(type);
            CHECK(ss::PrepareScheduleRecord(ok, w));
        }
        // type -> the field whose zero is refused
        struct Rule { uint32_t type; int field; };   // 0 type_data, 1 day, 2 weekday, 3 week, 4 month, 5 repeat, 6 active
        const Rule rules[] = {{2, 0}, {2, 1}, {3, 2}, {4, 0}, {4, 3}, {4, 2}, {5, 3}, {5, 2}, {6, 1}, {7, 0}, {7, 4}, {7, 3}, {7, 2},
                              {8, 0}, {8, 4}, {8, 1}, {9, 5}, {9, 6}};
        for (const Rule &rule : rules) {
            ss::ScheduleRecord r = base(rule.type);
            switch (rule.field) {
            case 0: r.type_data = 0; break;
            case 1: r.day = 0; break;
            case 2: r.day_of_week = 0; break;
            case 3: r.week = 0; break;
            case 4: r.month = 0; break;
            case 5: r.repeat_minutes = 0; break;
            default: r.active_minutes = 0; break;
            }
            CHECK(!ss::PrepareScheduleRecord(r, w));
        }
        // a value a type does not use may be zero: type 3 needs only the weekday
        ss::ScheduleRecord t3 = base(3);
        t3.type_data = 0; t3.day = 0; t3.week = 0; t3.month = 0;
        CHECK(ss::PrepareScheduleRecord(t3, w));
        // the duration is compared signed
        ss::ScheduleRecord neg = base(1);
        neg.duration_seconds = 0x80000000u;
        CHECK(!ss::PrepareScheduleRecord(neg, w));
        // type 10: 2028-12-31 23:59:59 + 3600 s + 10 s = 2029-01-01 01:00:09 (a leap year before it)
        ss::ScheduleRecord t10 = base(10);
        t10.start = ss::ScheduleTime{2028, 12, 31, 9, 9, 9, 0};
        t10.start_hour = 23; t10.start_minute = 59; t10.start_second = 59;
        t10.duration_seconds = 3600;
        CHECK(ss::PrepareScheduleRecord(t10, w));
        check::eq(ss::FormatScheduleTime(t10.start), "2028-12-31 23:59:59", "smc_sr_scheduler: type 10 start");
        check::eq(ss::FormatScheduleTime(t10.end), "2029-01-01 01:00:09", "smc_sr_scheduler: type 10 end");
        // the end rolls over a leap day: 2028-02-28 23:59:55 + 10 s + 10 s = 2028-02-29 00:00:15
        ss::ScheduleRecord leap = base(10);
        leap.start = ss::ScheduleTime{2028, 2, 28, 0, 0, 0, 0};
        leap.start_hour = 23; leap.start_minute = 59; leap.start_second = 55;
        leap.duration_seconds = 10;
        CHECK(ss::PrepareScheduleRecord(leap, w));
        check::eq(ss::FormatScheduleTime(leap.end), "2028-02-29 00:00:15", "smc_sr_scheduler: type 10 leap day");
    }
    done("test_smc_sr_scheduler_prepare_record");

    // A record that was read is written back unchanged, also its reserved bytes and the bytes after the NULs.
    {
        namespace ss = silkroad::smc::sr_scheduler;
        std::vector<uint8_t> raw(0x913);
        for (size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<uint8_t>(i * 7 + 3);
        ss::ScheduleRecord rec;
        CHECK(ss::DecodeScheduleRecord(raw, rec));
        CHECK(ss::EncodeScheduleRecord(rec) == raw);
        check::eq_u(rec.schedule_index, 0x18110a03u, "smc_sr_scheduler: record +0 is the schedule index");
        check::eq_u(rec.start.year, static_cast<unsigned>(raw[8] | (raw[9] << 8)), "smc_sr_scheduler: record +8 is the start year");
        check::eq_u(rec.start.reserved, static_cast<unsigned>(raw[20] | (raw[21] << 8) | (raw[22] << 16) | (raw[23] << 24)),
                    "smc_sr_scheduler: record +0x14 are the reserved bytes of the start");
        check::eq_u(rec.duration_seconds,
                    static_cast<unsigned>(raw[0x37] | (raw[0x38] << 8) | (raw[0x39] << 16) | (raw[0x3a] << 24)),
                    "smc_sr_scheduler: record +0x37 is the duration");
        std::vector<uint8_t> shorter(0x912);
        CHECK(!ss::DecodeScheduleRecord(shorter, rec));
        // a text longer than its buffer is refused and the buffer is kept
        CHECK(!ss::SetParamText(rec, std::string(256, 'x')));
        CHECK(ss::SetParamText(rec, std::string(255, 'x')));
        CHECK(!ss::SetDescriptionText(rec, std::string(2000, 'x')));
    }
    done("test_smc_sr_scheduler_record_round_trip");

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

    // The console verbs are what their names say: the reads need no --yes, the delete does, and the retail
    // ShardManager's do-nothing "update" is not offered.
    {
#ifdef _WIN32
        _putenv_s("SMC_SCHED_TEST_PASS", "pw");
#else
        setenv("SMC_SCHED_TEST_PASS", "pw", 1);
#endif
        silkroad::smc::sr_scheduler::RegisterSrSchedulerVerbs();
        int connects = 0;
        check::eq_u(static_cast<unsigned>(RunConsole({"sr-scheduler", "defines", "1"}, connects)), 0u, "smc_sr_scheduler: defines runs without --yes");
        check::eq_u(static_cast<unsigned>(connects), 1u, "smc_sr_scheduler: defines connects");
        check::eq_u(static_cast<unsigned>(RunConsole({"sr-scheduler", "schedules", "1", "2"}, connects)), 0u, "smc_sr_scheduler: schedules runs without --yes");
        connects = 0;
        check::eq_u(static_cast<unsigned>(RunConsole({"sr-scheduler", "delete", "1", "2", "3"}, connects)), 2u, "smc_sr_scheduler: delete needs --yes");
        check::eq_u(static_cast<unsigned>(connects), 0u, "smc_sr_scheduler: delete without --yes does not connect");
        check::eq_u(static_cast<unsigned>(RunConsole({"sr-scheduler", "delete", "1", "2", "3", "--yes"}, connects)), 0u, "smc_sr_scheduler: delete with --yes");
        check::eq_u(static_cast<unsigned>(connects), 1u, "smc_sr_scheduler: delete with --yes connects");
        connects = 0;
        check::eq_u(static_cast<unsigned>(RunConsole({"sr-scheduler", "update", "1", "0", "0", "0", "0", "--yes"}, connects)), 2u, "smc_sr_scheduler: no update verb");
        check::eq_u(static_cast<unsigned>(connects), 0u, "smc_sr_scheduler: unknown verb does not connect");
    }
    done("test_smc_sr_scheduler_console_verbs");

    // ---- parsers: layout, truncation, trailing bytes --------------------------------------------
    // 0x8019 / SR_Scheduler.dll: [u8 result][u32 server time][u8 more] { [u32 idx][124 name][2000 desc][u8] }.
    {
        silkroad::smc::sr_scheduler::DefineListResult res;
        const std::vector<uint8_t> rec1 = Cat({U32v(3), Fixed("nightly", 124), Fixed("every night", 2000)});
        const std::vector<uint8_t> rec2 = Cat({U32v(0x10), Fixed("", 124), Fixed("", 2000)});
        CHECK(silkroad::smc::sr_scheduler::ParseDefineList(
            Pkt(0x8019, Cat({{0x01}, U32v(2), {0x01}, rec1, {0x01}, rec2, {0x00}})), res, why));
        check::eq_u(static_cast<unsigned>(res.rows.size()), 2u, "smc_sr_scheduler: 0x8019 row count");
        check::eq_u(res.result, 1u, "smc_sr_scheduler: 0x8019 leading byte");
        check::eq_u(res.server_time, 2u, "smc_sr_scheduler: 0x8019 server time");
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

    // 0x801a / SR_Scheduler.dll FUN_10003f50: [u8 result][u8 more] { [0x913 record][u8 more] }.
    {
        namespace ss = silkroad::smc::sr_scheduler;
        std::vector<uint8_t> raw(0x913, 0x00);
        raw[0] = 7;                       // schedule index
        raw[4] = 5;                       // define index
        raw[8] = 0xea; raw[9] = 0x07;     // start year 2026
        raw[0x28] = 3;                    // type
        raw[0x30] = 1;                    // weekday
        raw[0x37] = 0x10; raw[0x38] = 0x0e;   // duration 3600
        raw[0x43] = 'x';                  // param
        raw[0x143] = 'y';                 // description
        ss::ScheduleListResult res;
        CHECK(ss::ParseScheduleList(Pkt(0x801a, Cat({{0x01, 0x01}, raw, {0x01}, raw, {0x00}})), res, why));
        check::eq_u(res.result, 1u, "smc_sr_scheduler: 0x801a result");
        check::eq_u(static_cast<unsigned>(res.rows.size()), 2u, "smc_sr_scheduler: 0x801a rows");
        if (res.rows.size() == 2) {
            check::eq_u(res.rows[0].schedule_index, 7u, "smc_sr_scheduler: 0x801a schedule index");
            check::eq_u(res.rows[0].define_index, 5u, "smc_sr_scheduler: 0x801a define index");
            check::eq_u(res.rows[0].start.year, 2026u, "smc_sr_scheduler: 0x801a start year");
            check::eq_u(res.rows[0].type, 3u, "smc_sr_scheduler: 0x801a type");
            check::eq_u(res.rows[0].day_of_week, 1u, "smc_sr_scheduler: 0x801a weekday");
            check::eq_u(res.rows[0].duration_seconds, 3600u, "smc_sr_scheduler: 0x801a duration");
            check::eq(ss::ParamText(res.rows[1]), "x", "smc_sr_scheduler: 0x801a param");
            check::eq(ss::DescriptionText(res.rows[1]), "y", "smc_sr_scheduler: 0x801a description");
        }
        // an empty list and trailing bytes
        CHECK(ss::ParseScheduleList(Pkt(0x801a, {0x01, 0x00}), res, why) && res.rows.empty());
        CHECK(ss::ParseScheduleList(Pkt(0x801a, Cat({{0x01, 0x01}, raw, {0x00, 0xff}})), res, why) && res.rows.size() == 1);
        // a record cut by one byte, a record without its terminator
        CHECK(!ss::ParseScheduleList(Pkt(0x801a, Cat({{0x01, 0x01}, std::vector<uint8_t>(raw.begin(), raw.end() - 1)})), res, why));
        CHECK(!ss::ParseScheduleList(Pkt(0x801a, Cat({{0x01, 0x01}, raw})), res, why));
    }
    done("test_smc_sr_scheduler_parse_schedule_list");

    // 0x801b typed / SR_Scheduler.dll LAB_100042f0: [u8 result][u8 action][u32 define][u32 schedule][record].
    {
        namespace ss = silkroad::smc::sr_scheduler;
        std::vector<uint8_t> raw(0x913, 0x00);
        raw[0] = 12;   // the new schedule index, repeated in the record
        ss::ActionAnswer a;
        CHECK(ss::ParseActionAnswer(Pkt(0x801b, Cat({{0x01, 0x00}, U32v(5), U32v(12), raw})), a, why));
        check::eq_u(a.result, 1u, "smc_sr_scheduler: 0x801b result");
        check::eq_u(a.action, 0u, "smc_sr_scheduler: 0x801b action");
        check::eq_u(a.define_index, 5u, "smc_sr_scheduler: 0x801b define");
        check::eq_u(a.schedule_index, 12u, "smc_sr_scheduler: 0x801b schedule");
        check::eq_u(a.record.schedule_index, 12u, "smc_sr_scheduler: 0x801b record schedule");
        CHECK(!ss::ParseActionAnswer(Pkt(0x801b, Cat({{0x01, 0x00}, U32v(5), U32v(12)})), a, why));
        CHECK(!ss::ParseActionAnswer(Pkt(0x801a, Cat({{0x01, 0x00}, U32v(5), U32v(12), raw})), a, why));
    }
    done("test_smc_sr_scheduler_parse_action_answer");

    // 0x801b raw: the body is kept verbatim.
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
