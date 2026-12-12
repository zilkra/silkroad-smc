// SR_Notice codec: the relayed 0x4004 send-notice request and the 0x8004 answer body
// (docs/plugins/SR_Notice.md; export lines cited in the codec).
#include "check.h"
#include "silkroad/smc/plugins/sr_notice.h"

#include <cstdint>
#include <string>
#include <vector>

namespace {

void PushU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

void test_sr_notice_build_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_notice::BuildSendNotice("hi");
    std::vector<uint8_t> want = {0x02, 0x00, 'h', 'i'};
    check::eq_u(p.opcode, 0x4004, "sr_notice build opcode");
    check::eq_u(static_cast<unsigned>(p.body.size()), static_cast<unsigned>(want.size()), "sr_notice build body size");
    check::is_true(p.body == want, "sr_notice build body");
}

void test_sr_notice_build_at_retail_limit() {
    const std::string text(200, 'x');
    const silkroad::net::Packet p = silkroad::smc::sr_notice::BuildSendNotice(text);
    check::eq_u(static_cast<unsigned>(p.body.size()), 202, "sr_notice 200-byte body size");
    check::eq_u(static_cast<unsigned>(p.body[0]), 200, "sr_notice 200-byte length low");
    check::eq_u(static_cast<unsigned>(p.body[1]), 0, "sr_notice 200-byte length high");
    check::is_true(p.body[2] == 'x' && p.body[201] == 'x', "sr_notice 200-byte payload");
}

// Success answer: result 1, shard id, then [u16 len][chars] (SR_Notice.dll).
std::vector<uint8_t> SuccessBody(const std::string &text, uint16_t shard) {
    std::vector<uint8_t> body = {1};
    PushU16(body, shard);
    PushU16(body, static_cast<uint16_t>(text.size()));
    body.insert(body.end(), text.begin(), text.end());
    return body;
}

void test_sr_notice_parse_golden() {
    // 01 | 34 12 | 02 00 | 'h' 'i'
    const std::vector<uint8_t> body = {0x01, 0x34, 0x12, 0x02, 0x00, 'h', 'i'};
    silkroad::smc::sr_notice::SendNoticeResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(0x8004, body), r, why), "sr_notice parse golden");
    check::eq(why, "", "sr_notice parse golden reason");
    check::eq_u(r.result, 1, "sr_notice result");
    check::eq_u(r.shard_id, 0x1234, "sr_notice shard id");
    check::eq(r.text, "hi", "sr_notice echoed text");
}

void test_sr_notice_parse_success_without_length_fails() {
    std::vector<uint8_t> body = {1};
    PushU16(body, 0x1234);
    silkroad::smc::sr_notice::SendNoticeResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(0x8004, body), r, why),
                   "sr_notice success needs the text length");
    body.push_back(0x02);   // one byte of the u16 length
    check::is_true(!silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(0x8004, body), r, why),
                   "sr_notice success half length");
}

void test_sr_notice_parse_text_length_clamped() {
    // length 9 but only 3 chars remain: FUN_10002aa0 clamps.
    std::vector<uint8_t> body = {1, 0x01, 0x00, 0x09, 0x00, 'a', 'b', 'c'};
    silkroad::smc::sr_notice::SendNoticeResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(0x8004, body), r, why), "sr_notice clamped length");
    check::eq(r.text, "abc", "sr_notice clamped text");
}

void test_sr_notice_parse_failure_result() {
    std::vector<uint8_t> body = {0};
    PushU16(body, 0x0002);
    silkroad::smc::sr_notice::SendNoticeResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(0x8004, body), r, why), "sr_notice parse result 0");
    check::eq_u(r.result, 0, "sr_notice result 0 value");
    check::eq_u(r.shard_id, 2, "sr_notice result 0 shard");
}

void test_sr_notice_parse_wrong_opcode() {
    std::vector<uint8_t> body = SuccessBody("x", 1);
    silkroad::smc::sr_notice::SendNoticeResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(0x4004, body), r, why), "sr_notice parse wrong opcode");
    check::is_true(!why.empty(), "sr_notice wrong opcode reason");
}

void test_sr_notice_parse_every_truncation_fails() {
    const std::vector<uint8_t> full = SuccessBody("hi", 0x1234);
    // The result byte, the shard id and the u16 text length (first 5 bytes) are all required.
    int accepted = 0;
    for (size_t cut = 0; cut < 5; ++cut) {
        silkroad::smc::sr_notice::SendNoticeResult r;
        std::string why;
        if (silkroad::smc::sr_notice::ParseSendNoticeResult(
                Pkt(0x8004, std::vector<uint8_t>(full.begin(), full.begin() + cut)), r, why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0, "sr_notice truncated bodies accepted");
}

void test_sr_notice_parse_trailing_bytes_accepted() {
    std::vector<uint8_t> body = SuccessBody("hi", 0x1234);
    body.push_back(0xff);
    silkroad::smc::sr_notice::SendNoticeResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(0x8004, body), r, why), "sr_notice trailing bytes");
    check::eq(r.text, "hi", "sr_notice trailing bytes text");
    std::vector<uint8_t> fail = {0};
    PushU16(fail, 2);
    fail.push_back(0x55);
    check::is_true(silkroad::smc::sr_notice::ParseSendNoticeResult(Pkt(0x8004, fail), r, why),
                   "sr_notice failure result trailing bytes");
}

} // namespace

int run_smc_sr_notice_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_sr_notice_build_golden(); done("test_sr_notice_build_golden");
    test_sr_notice_build_at_retail_limit(); done("test_sr_notice_build_at_retail_limit");
    test_sr_notice_parse_golden(); done("test_sr_notice_parse_golden");
    test_sr_notice_parse_failure_result(); done("test_sr_notice_parse_failure_result");
    test_sr_notice_parse_wrong_opcode(); done("test_sr_notice_parse_wrong_opcode");
    test_sr_notice_parse_every_truncation_fails(); done("test_sr_notice_parse_every_truncation_fails");
    test_sr_notice_parse_trailing_bytes_accepted(); done("test_sr_notice_parse_trailing_bytes_accepted");
    test_sr_notice_parse_success_without_length_fails(); done("test_sr_notice_parse_success_without_length_fails");
    test_sr_notice_parse_text_length_clamped(); done("test_sr_notice_parse_text_length_clamped");
    return 0;
}
