// UserControl plugin codec: layout, truncation and string-edge cases for both parsers. The
// golden bodies are written out by hand from the retail export UserControl.dll lines cited at each test, never from
// the parser's output. The plugin sends nothing, so it has no builders.
#include "check.h"
#include "silkroad/smc/plugins/user_control.h"
#include "text_safe.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace {

#define CHECK(c) check::is_true((c), "smc_user_control: " #c)

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

// One wire row exactly as FUN_100022b0 reads it:
//   account u32, char u32, u8, [u16 len]text, u8, u16, 16-byte IP.
std::vector<uint8_t> Row() {
    return {0x04, 0x03, 0x02, 0x01,                                  // account id 0x01020304
            0x08, 0x07, 0x06, 0x05,                                  // char id 0x05060708
            0x07,                                                    // +0x28 byte
            0x02, 0x00, 'g', 'm',                                    // the row string
            0x09,                                                    // +0x24 byte
            0x34, 0x12,                                              // +0x26 u16
            '1', '0', '.', '0', '.', '0', '.', '7', 0, 0, 0, 0, 0, 0, 0, 0};   // 16-byte client IP
}

}  // namespace

int run_smc_user_control_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    std::string why;

    // 0xB200 / UserControl.dll: result byte, row flag, row, flag.
    {
        std::vector<uint8_t> body = {0x01, 0x01};
        const std::vector<uint8_t> row = Row();
        body.insert(body.end(), row.begin(), row.end());
        body.push_back(0x00);
        silkroad::smc::user_control::UserListResult page;
        CHECK(silkroad::smc::user_control::ParseUserList(Pkt(0xb200, body), page, why));
        CHECK(page.page() && page.result == 1 && page.rows.size() == 1);
        if (page.rows.size() == 1) {
            const silkroad::smc::user_control::UserRow &r = page.rows[0];
            check::eq_u(r.client_ip, 0x01020304u, "smc_user_control: row client ip");
            check::eq(silkroad::smc::user_control::Ipv4Text(r.client_ip), "4.3.2.1", "smc_user_control: ip text is memory order");
            check::eq_u(r.jid, 0x05060708u, "smc_user_control: row jid");
            check::eq_u(r.grade, 7u, "smc_user_control: row grade byte");
            check::eq(r.user_id, "gm", "smc_user_control: row string");
            check::eq_u(r.content_id, 9u, "smc_user_control: row content id");
            check::eq_u(r.shard_id, 0x1234u, "smc_user_control: row shard id");
        }
        // an empty page
        CHECK(silkroad::smc::user_control::ParseUserList(Pkt(0xb200, {0x01, 0x00}), page, why) && page.rows.empty());
        // two rows in one page
        std::vector<uint8_t> two = {0x01, 0x01};
        two.insert(two.end(), row.begin(), row.end());
        two.push_back(0x01);
        two.insert(two.end(), row.begin(), row.end());
        two.push_back(0x00);
        CHECK(silkroad::smc::user_control::ParseUserList(Pkt(0xb200, two), page, why) && page.rows.size() == 2);
        // a non-page result: one further byte is read and the list is untouched
        CHECK(silkroad::smc::user_control::ParseUserList(Pkt(0xb200, {0x00, 0x2a}), page, why));
        CHECK(!page.page() && page.extra == 0x2a && page.rows.empty());
        CHECK(silkroad::smc::user_control::ParseUserList(Pkt(0xb200, {0x02, 0x00}), page, why) && !page.page());
    }
    done("test_smc_user_control_parse_user_list");

    // Truncation of every field the parser reads fails; trailing bytes after the final flag are ignored.
    {
        silkroad::smc::user_control::UserListResult page;
        CHECK(!silkroad::smc::user_control::ParseUserList(Pkt(0xb200, {}), page, why));
        CHECK(!silkroad::smc::user_control::ParseUserList(Pkt(0xb200, {0x01}), page, why));       // no row flag
        CHECK(!silkroad::smc::user_control::ParseUserList(Pkt(0xb200, {0x00}), page, why));       // no extra byte
        const std::vector<uint8_t> row = Row();
        std::vector<uint8_t> body = {0x01, 0x01};
        body.insert(body.end(), row.begin(), row.end() - 1);                            // 15-byte IP field
        CHECK(!silkroad::smc::user_control::ParseUserList(Pkt(0xb200, body), page, why));
        std::vector<uint8_t> no_flag = {0x01, 0x01};
        no_flag.insert(no_flag.end(), row.begin(), row.end());                           // row, no flag
        CHECK(!silkroad::smc::user_control::ParseUserList(Pkt(0xb200, no_flag), page, why));
        // a truncated fixed field before the string
        CHECK(!silkroad::smc::user_control::ParseUserList(Pkt(0xb200, {0x01, 0x01, 0x04, 0x03}), page, why));
        // wrong opcode
        CHECK(!silkroad::smc::user_control::ParseUserList(Pkt(0xb201, {0x01, 0x00}), page, why));
        // retail returns after the loop, so trailing bytes are not an error
        std::vector<uint8_t> trailing = {0x01, 0x00, 0xde, 0xad};
        CHECK(silkroad::smc::user_control::ParseUserList(Pkt(0xb200, trailing), page, why) && page.rows.empty());
    }
    done("test_smc_user_control_parse_user_list_truncated");

    // String edge: a [u16 len] past the end of the body fails (reads the length/ the bytes).
    {
        silkroad::smc::user_control::UserListResult page;
        std::vector<uint8_t> body = {0x01, 0x01};
        body.insert(body.end(), 9, 0x00);   // account(4) + char(4) + the +0x28 byte(1)
        body.push_back(0x00);               // [u16 len] = 0x2000
        body.push_back(0x20);
        body.insert(body.end(), 3, 'a');    // only three bytes left
        CHECK(!silkroad::smc::user_control::ParseUserList(Pkt(0xb200, body), page, why));
        check::is_true(why.find("string length") != std::string::npos, "smc_user_control: string reason");
        // a zero-length string is legal
        std::vector<uint8_t> empty_text = {0x01, 0x01};
        empty_text.insert(empty_text.end(), 9, 0x00);   // account(4) + char(4) + the +0x28 byte(1)
        empty_text.push_back(0x00);                     // [u16 len] = 0
        empty_text.push_back(0x00);
        empty_text.push_back(0x00);                     // the +0x24 byte
        empty_text.push_back(0x07);                     // the +0x26 u16 = 0x0007
        empty_text.push_back(0x00);
        empty_text.insert(empty_text.end(), 16, 0x00);  // 16-byte IP
        empty_text.push_back(0x00);                     // final flag
        CHECK(silkroad::smc::user_control::ParseUserList(Pkt(0xb200, empty_text), page, why) && page.rows.size() == 1);
        if (page.rows.size() == 1) {
            check::is_true(page.rows[0].user_id.empty(), "smc_user_control: empty row string");
            check::eq_u(page.rows[0].shard_id, 0x0007u, "smc_user_control: row u16 after an empty string");
        }
    }
    done("test_smc_user_control_parse_string_edge");

    // 0xB201 / UserControl.dll: [u8 result] and, when result == 2, [u8 reason].
    {
        silkroad::smc::user_control::BanResult ban;
        CHECK(silkroad::smc::user_control::ParseBanResult(Pkt(0xb201, {0x01}), ban, why) && !ban.failed());
        CHECK(silkroad::smc::user_control::ParseBanResult(Pkt(0xb201, {0x02, 0x01}), ban, why) && ban.failed() &&
              ban.reason == 1);
        check::eq(std::string(silkroad::smc::user_control::BanReasonText(ban.reason)), "cannot find user",
                  "smc_user_control: ban reason 1");
        CHECK(silkroad::smc::user_control::ParseBanResult(Pkt(0xb201, {0x02, 0x02}), ban, why) && ban.reason == 2);
        check::eq(std::string(silkroad::smc::user_control::BanReasonText(ban.reason)), "relay failed",
                  "smc_user_control: ban reason 2");
        CHECK(!*silkroad::smc::user_control::BanReasonText(7));
        // any other result byte is the success text
        CHECK(silkroad::smc::user_control::ParseBanResult(Pkt(0xb201, {0x05}), ban, why) && !ban.failed());
        // truncation and wrong opcode
        CHECK(!silkroad::smc::user_control::ParseBanResult(Pkt(0xb201, {}), ban, why));
        CHECK(!silkroad::smc::user_control::ParseBanResult(Pkt(0xb201, {0x02}), ban, why));
        CHECK(!silkroad::smc::user_control::ParseBanResult(Pkt(0xb200, {0x01}), ban, why));
        // trailing bytes are ignored
        CHECK(silkroad::smc::user_control::ParseBanResult(Pkt(0xb201, {0x01, 0xff}), ban, why) && !ban.failed());
    }
    done("test_smc_user_control_parse_ban_result");

    // The 16 bytes are a SYSTEMTIME (year, month, day of week, day, hour, minute, second, ms), not an address text.
    {
        silkroad::smc::user_control::UserRow row;
        const uint8_t t[16] = {0xea, 0x07, 0x0c, 0x00, 0x05, 0x00, 0x0d, 0x00, 0x0a, 0x00, 0x1e, 0x00, 0x2d, 0x00, 0x00, 0x00};
        std::copy(t, t + 16, row.login_time.begin());
        check::eq(silkroad::smc::user_control::LoginTimeText(row), "2026-12-13 10:30:45", "smc_user_control: login time text");
        check::eq_u(silkroad::smc::user_control::LoginTimeOf(row).day_of_week, 5u, "smc_user_control: login time day of week");
        check::eq(silkroad::smc::user_control::GradeText(3), "franchised (pcbang)", "smc_user_control: grade text");
    }
    done("test_smc_user_control_login_time");

    // Server-provided row text is neutralised for the console.
    {
        silkroad::smc::user_control::UserRow row;
        row.user_id = "\x1b[31m";
        check::eq(silkroad::smc::SafeText(row.user_id), "\\x1b[31m", "smc_user_control: safe text");
    }
    done("test_smc_user_control_safe_text");

    // 0x7200 / 0x7201: push imm in the image, [u16 len][text], 1..0x80 bytes.
    {
        const silkroad::net::Packet q = silkroad::smc::user_control::BuildUserQuery("*");
        CHECK(q.opcode == 0x7200 && q.body == (std::vector<uint8_t>{0x01, 0x00, '*'}));
        const silkroad::net::Packet b = silkroad::smc::user_control::BuildBan("gm");
        CHECK(b.opcode == 0x7201 && b.body == (std::vector<uint8_t>{0x02, 0x00, 'g', 'm'}));
        CHECK(silkroad::smc::user_control::BuildUserQuery("").opcode == 0);
        CHECK(silkroad::smc::user_control::BuildBan(std::string(0x81, 'a')).opcode == 0);
        CHECK(silkroad::smc::user_control::BuildBan(std::string(0x80, 'a')).opcode == 0x7201);
    }
    done("test_smc_user_control_build_requests");

    return 0;
}
