// ServerControl plugin codec: golden bytes for every builder and layout / truncation cases for
// every parser. Golden bodies are written out by hand from the retail export ServerControl.dll lines cited at each
// test, never from the builder's output.
#include "check.h"
#include "smc/plugins/server_control.h"

#include <cstdint>
#include <string>
#include <vector>

namespace {

#define CHECK(c) check::is_true((c), "smc_server_control: " #c)

namespace sc = smc::server_control;

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

bool Bytes(const silkroad::net::Packet &p, uint16_t op, const std::vector<uint8_t> &want) {
    return p.opcode == op && p.body == want;
}

// Every strict prefix of `body` must fail to parse with `parse`.
template <typename Out, typename Fn>
bool AllPrefixesFail(uint16_t op, const std::vector<uint8_t> &body, size_t from, Fn parse) {
    for (size_t n = from; n < body.size(); ++n) {
        Out out;
        std::string why;
        if (parse(Pkt(op, std::vector<uint8_t>(body.begin(), body.begin() + n)), out, why)) return false;
    }
    return true;
}

}  // namespace

int run_smc_server_control_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };

    // ---- builders: one golden-bytes test per builder -------------------------------------------
    // 0x7005 / ServerControl.dll FUN_10010830: one FUN_10010830(puVar6) of a ushort id.
    CHECK(Bytes(sc::BuildFacultyPoll(0x0109), 0x7005, {0x09, 0x01}));
    done("test_smc_server_control_build_faculty_poll");

    // 0x7006 / :6798-6800: one FUN_10010830 of the row's leading ushort.
    CHECK(Bytes(sc::BuildLaunchRequest(0x0203), 0x7006, {0x03, 0x02}));
    done("test_smc_server_control_build_launch");

    // 0x7007 / :6869-6874 (normal) and 0x7308 / :6870 (forced): same one-ushort body, opcode picked by the flag.
    CHECK(Bytes(sc::BuildShutdownRequest(0x0203, false), 0x7007, {0x03, 0x02}));
    CHECK(Bytes(sc::BuildShutdownRequest(0x0203, true), 0x7308, {0x03, 0x02}));
    done("test_smc_server_control_build_shutdown");

    // 0x7008 / :7329-7338: [u8 1 start / 2 stop][u16 node id].
    CHECK(Bytes(sc::BuildServiceStartStop(true, 0x0102), 0x7008, {0x01, 0x02, 0x01}));
    CHECK(Bytes(sc::BuildServiceStartStop(false, 0x0102), 0x7008, {0x02, 0x02, 0x01}));
    done("test_smc_server_control_build_service_start_stop");

    // 0x7009 / :13313-13319: a raw 2-byte store of the machine node id.
    CHECK(Bytes(sc::BuildPerfPoll(0x0004), 0x7009, {0x04, 0x00}));
    done("test_smc_server_control_build_perf_poll");

    // 0x7010 mode 0 / :6196-6201: [u16 shard][u8 0][u16 len][name]; "max shard name is 16 byte" (:6204) -> nothing sent.
    {
        const auto p = sc::BuildShardNameChange(3, "Ab");
        CHECK(p && Bytes(*p, 0x7010, {0x03, 0x00, 0x00, 0x02, 0x00, 'A', 'b'}));
        CHECK(sc::BuildShardNameChange(3, std::string(16, 'x')).has_value());
        CHECK(!sc::BuildShardNameChange(3, std::string(17, 'x')).has_value());
    }
    done("test_smc_server_control_build_shard_name");

    // 0x7010 mode 1 / :6214-6219: [u16 shard][u8 1][value]; the value width is CAPTURE_GATED (u16).
    CHECK(Bytes(sc::BuildShardMaxUser(3, 0x0100), 0x7010, {0x03, 0x00, 0x01, 0x00, 0x01}));
    done("test_smc_server_control_build_shard_max_user");

    // 0x7011 / :6230-6254 (menu) and :7212 (sweep): [u16 shard][u8 type].
    CHECK(Bytes(sc::BuildServiceTypeChange(0x0007, 2), 0x7011, {0x07, 0x00, 0x02}));
    CHECK(Bytes(sc::BuildServiceTypeChange(0x0007, 0), 0x7011, {0x07, 0x00, 0x00}));
    done("test_smc_server_control_build_service_type");

    // 0x7012 / :13177-13178: alloc immediately followed by send, empty body.
    CHECK(Bytes(sc::BuildShardServiceListRequest(), 0x7012, {}));
    done("test_smc_server_control_build_shard_service_list");

    // 0x7202 / 0x7205 / :5873-5883: opcode only.
    CHECK(Bytes(sc::BuildRefreshArticle(), 0x7202, {}));
    CHECK(Bytes(sc::BuildRefreshFranchiseIp(), 0x7205, {}));
    done("test_smc_server_control_build_refresh");

    // 0x4014 / :7583 (u32 command) and :7630-7640 (u32 count, then one u32 per element of the int vector). The 0x7203
    // envelope is not part of the body.
    CHECK(Bytes(sc::BuildSuspectUserRequest(sc::kSuspectShow, {}), 0x4014, {0x02, 0x00, 0x00, 0x00}));
    CHECK(Bytes(sc::BuildSuspectUserRequest(sc::kSuspectShow, {1, 2}), 0x4014, {0x02, 0x00, 0x00, 0x00}));
    CHECK(Bytes(sc::BuildSuspectUserRequest(sc::kSuspectRegister, {0x01020304u, 5}), 0x4014,
                {0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x03, 0x02, 0x01, 0x05, 0x00, 0x00, 0x00}));
    CHECK(Bytes(sc::BuildSuspectUserRequest(sc::kSuspectUnregister, {}), 0x4014,
                {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}));
    // a list that cannot fit one frame is refused, not cut
    CHECK(sc::BuildSuspectUserRequest(sc::kSuspectRegister, std::vector<uint32_t>(2000, 1)).opcode == 0);
    CHECK(sc::BuildSuspectUserRequest(sc::kSuspectRegister, std::vector<uint32_t>(1020, 1)).opcode == 0x4014);
    done("test_smc_server_control_build_suspect_user");

    // ---- parsers --------------------------------------------------------------------------------
    // The opaque answers keep the body verbatim, accept any length, and check only the opcode.
    {
        struct Case {
            uint16_t op;
            bool (*fn)(const silkroad::net::Packet &, sc::RawAnswer &, std::string &);
        };
        const Case cases[] = {
            {0x2005, &sc::ParseTopologyPush},     {0xB005, &sc::ParseFacultyAnswer},
            {0xB006, &sc::ParseLaunchAnswer},     {0xB007, &sc::ParseShutdownAnswer},
            {0xB009, &sc::ParsePerfAnswer},       {0xB011, &sc::ParseServiceTypeAnswer},
            {0xB202, &sc::ParseArticleAnswer},    {0xB308, &sc::ParseForcedShutdownAnswer},
        };
        for (const Case &c : cases) {
            sc::RawAnswer a;
            std::string why;
            CHECK(c.fn(Pkt(c.op, {0x01, 0x02, 0x03}), a, why) && a.body == (std::vector<uint8_t>{0x01, 0x02, 0x03}));
            CHECK(c.fn(Pkt(c.op, {}), a, why) && a.body.empty());
            CHECK(!c.fn(Pkt(0x1234, {0x01}), a, why));
        }
    }
    done("test_smc_server_control_parse_opaque_answers");

    // 0xB008 / :13348-13375: u8, u8, u8, u16 in that order; trailing bytes accepted.
    {
        sc::ServiceAnswer a;
        std::string why;
        const std::vector<uint8_t> body = {0x01, 0x02, 0x03, 0x34, 0x12};
        CHECK(sc::ParseServiceAnswer(Pkt(0xB008, body), a, why));
        CHECK(a.first == 1 && a.second == 2 && a.third == 3 && a.node_id == 0x1234);
        auto longer = body;
        longer.push_back(0xff);
        CHECK(sc::ParseServiceAnswer(Pkt(0xB008, longer), a, why) && a.node_id == 0x1234);
        CHECK(AllPrefixesFail<sc::ServiceAnswer>(0xB008, body, 0, sc::ParseServiceAnswer));
        CHECK(!sc::ParseServiceAnswer(Pkt(0xB009, body), a, why));
    }
    done("test_smc_server_control_parse_service_answer");

    // 0xB010 / :13423-13503.
    {
        sc::ShardDataAnswer a;
        std::string why;
        // result 2: nothing else is read, so any tail is fine
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x02}), a, why) && a.failed());
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x02, 0x09, 0x09}), a, why) && a.failed());
        // mode 0: name string
        const std::vector<uint8_t> name = {0x01, 0x03, 0x00, 0x00, 0x02, 0x00, 'A', 'b'};
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, name), a, why));
        CHECK(!a.failed() && a.shard_id == 3 && a.mode == 0 && a.has_value && a.name == "Ab");
        // mode != 0: u16 max user, trailing bytes accepted
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x01, 0xE8, 0x03, 0xAA}), a, why));
        CHECK(a.mode == 1 && a.has_value && a.max_user == 1000);
        // an unknown flag bit in the mode byte still takes the numeric branch (retail: `== 0` test only)
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x80, 0x05, 0x00}), a, why) && a.max_user == 5);
        // the string reader clamps a long length to the bytes left (:14245-14249) instead of failing
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x00, 0x09, 0x00, 'x'}), a, why) && a.name == "x");
        // head only: the value is read only when the console knows the shard
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x00}), a, why) && !a.has_value);
        // a short value is has_value == false (retail reads it only for a known shard), not a failure
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x01, 0xE8}), a, why) && !a.has_value);
        CHECK(sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00, 0x00, 0x05}), a, why) && !a.has_value);
        // truncation of the head
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB010, {}), a, why));
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB010, {0x01}), a, why));
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03}), a, why));
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB010, {0x01, 0x03, 0x00}), a, why));
        CHECK(!sc::ParseShardDataAnswer(Pkt(0xB011, name), a, why));
    }
    done("test_smc_server_control_parse_shard_data_answer");

    // 0xB012 / :13513-13604.
    {
        sc::ShardServiceList a;
        std::string why;
        CHECK(sc::ParseShardServiceList(Pkt(0xB012, {0x02}), a, why) && a.failed() && a.entries.empty());
        CHECK(sc::ParseShardServiceList(Pkt(0xB012, {0x01, 0x00}), a, why) && !a.failed() && a.entries.empty());
        // entry = u16 shard, u8 type, u8 more (the loop flag); the last entry ends with 0
        const std::vector<uint8_t> two = {0x01, 0x01, 0x03, 0x00, 0x01, 0x01, 0x04, 0x00, 0x02, 0x00};
        CHECK(sc::ParseShardServiceList(Pkt(0xB012, two), a, why));
        CHECK(a.entries.size() == 2 && a.entries[0].shard_id == 3 && a.entries[0].service_type == 1 &&
              a.entries[1].shard_id == 4 && a.entries[1].service_type == 2);
        // bytes after the closing 0 are ignored (retail returns out of the loop)
        auto tail = two;
        tail.push_back(0x77);
        CHECK(sc::ParseShardServiceList(Pkt(0xB012, tail), a, why) && a.entries.size() == 2);
        // truncation: every strict prefix that has not yet read the closing flag
        CHECK(!sc::ParseShardServiceList(Pkt(0xB012, {}), a, why));
        CHECK(!sc::ParseShardServiceList(Pkt(0xB012, {0x01}), a, why));
        CHECK(AllPrefixesFail<sc::ShardServiceList>(0xB012, two, 0, sc::ParseShardServiceList));
        CHECK(!sc::ParseShardServiceList(Pkt(0xB010, two), a, why));
    }
    done("test_smc_server_control_parse_shard_service_list");

    // 0xB205 / :13395-13417: result 1 -> u32 count; anything else -> nothing more.
    {
        sc::FranchiseAnswer a;
        std::string why;
        CHECK(sc::ParseFranchiseAnswer(Pkt(0xB205, {0x01, 0x0A, 0x00, 0x00, 0x00}), a, why) && a.ok() && a.count == 10);
        CHECK(sc::ParseFranchiseAnswer(Pkt(0xB205, {0x01, 0x01, 0x02, 0x03, 0x04, 0xEE}), a, why) &&
              a.count == 0x04030201u);
        CHECK(sc::ParseFranchiseAnswer(Pkt(0xB205, {0x02}), a, why) && !a.ok());
        CHECK(sc::ParseFranchiseAnswer(Pkt(0xB205, {0x00, 0x99}), a, why) && !a.ok());
        CHECK(!sc::ParseFranchiseAnswer(Pkt(0xB205, {}), a, why));
        CHECK(!sc::ParseFranchiseAnswer(Pkt(0xB205, {0x01}), a, why));
        CHECK(!sc::ParseFranchiseAnswer(Pkt(0xB205, {0x01, 0x0A, 0x00, 0x00}), a, why));
        CHECK(!sc::ParseFranchiseAnswer(Pkt(0xB202, {0x01, 0x0A, 0x00, 0x00, 0x00}), a, why));
    }
    done("test_smc_server_control_parse_franchise_answer");

    // 0x8014 / :13613-13722: u32, u16, u32, u32 then count x u32 (the list is skipped when the third u32 is 2).
    {
        sc::SuspectUserAnswer a;
        std::string why;
        const std::vector<uint8_t> ok = {0x07, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
                                         0x02, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00};
        CHECK(sc::ParseSuspectUserAnswer(Pkt(0x8014, ok), a, why));
        CHECK(a.first == 7 && a.shard_id == 3 && a.status == 1 && a.count == 2 && !a.failed());
        CHECK(a.jids == (std::vector<uint32_t>{10, 11}));
        auto longer = ok;
        longer.push_back(0xff);
        CHECK(sc::ParseSuspectUserAnswer(Pkt(0x8014, longer), a, why) && a.jids.size() == 2);
        // a zero count needs no list
        CHECK(sc::ParseSuspectUserAnswer(
            Pkt(0x8014, {0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), a, why) && a.count == 0 && a.jids.empty());
        // failure (status 2): the list is never walked, so the claimed count needs no bytes
        CHECK(sc::ParseSuspectUserAnswer(
            Pkt(0x8014, {0, 0, 0, 0, 3, 0, 2, 0, 0, 0, 9, 0, 0, 0}), a, why) && a.failed() && a.jids.empty());
        // truncation of the four head fields fails; a short list keeps the whole u32s and is marked truncated
        for (size_t n = 0; n < 14; ++n) {
            CHECK(!sc::ParseSuspectUserAnswer(Pkt(0x8014, std::vector<uint8_t>(ok.begin(), ok.begin() + n)), a, why));
        }
        CHECK(sc::ParseSuspectUserAnswer(Pkt(0x8014, std::vector<uint8_t>(ok.begin(), ok.begin() + 20)), a, why));
        CHECK(a.truncated && a.jids == (std::vector<uint32_t>{10}));
        CHECK(sc::ParseSuspectUserAnswer(
            Pkt(0x8014, {0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}), a, why) && a.truncated && a.jids.empty());
        CHECK(sc::ParseSuspectUserAnswer(Pkt(0x8014, ok), a, why) && !a.truncated);
        CHECK(!sc::ParseSuspectUserAnswer(Pkt(0xB014, ok), a, why));
    }
    done("test_smc_server_control_parse_suspect_user_answer");

    return 0;
}
