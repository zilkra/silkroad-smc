// Security plugin codec: golden bytes for every builder and layout/truncation cases for every
// parser. Golden bodies are written out by hand from the retail export Security.dll lines cited at each test (and,
// for the widths that export lost, the GlobalManager readers cited in security.h), never from the builder's output.
#include "check.h"
#include "silkroad/smc/plugins/security.h"
#include "text_safe.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

#define CHECK(c) check::is_true((c), "smc_security: " #c)

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

bool Bytes(const silkroad::net::Packet &p, uint16_t op, const std::vector<uint8_t> &want) {
    return p.opcode == op && p.body == want;
}

// Writes a NUL-terminated field at `offset` (the layout the export reads: Security.dll).
void PutField(std::vector<uint8_t> &rec, size_t offset, const char *text) {
    std::memcpy(&rec[offset], text, std::strlen(text));
}

}  // namespace

int run_smc_security_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    std::string why;

    // ---- builders: one golden-bytes test per builder -------------------------------------------
    // 0x7300 / Security.dll: [u16 len]name[u16 len]description.
    CHECK(Bytes(silkroad::smc::security::BuildAddDescription("Ab", "Cd"), 0x7300,
                {0x02, 0x00, 'A', 'b', 0x02, 0x00, 'C', 'd'}));
    CHECK(Bytes(silkroad::smc::security::BuildAddDescription("", ""), 0x7300, {0x00, 0x00, 0x00, 0x00}));
    done("test_smc_security_build_add_description");

    // 0x7301 / Security.dll: one u32 (sub_446fc0 reads ID:u32).
    CHECK(Bytes(silkroad::smc::security::BuildDeleteDescription(0x01020304u), 0x7301, {0x04, 0x03, 0x02, 0x01}));
    CHECK(Bytes(silkroad::smc::security::BuildDeleteDescription(0), 0x7301, {0x00, 0x00, 0x00, 0x00}));
    done("test_smc_security_build_delete_description");

    // 0x7304 / Security.dll: [u8 group][u32 description] (sub_4474d0 reads GroupID:u8, DescID:u32).
    CHECK(Bytes(silkroad::smc::security::BuildAssignDescription(7, 0x01020304u), 0x7304,
                {0x07, 0x04, 0x03, 0x02, 0x01}));
    done("test_smc_security_build_assign_description");

    // 0x7305 / Security.dll: [u8 group][u32 description] (sub_447650 reads the same pair).
    CHECK(Bytes(silkroad::smc::security::BuildUnassignDescription(0xff, 0x0a0b0c0du), 0x7305,
                {0xff, 0x0d, 0x0c, 0x0b, 0x0a}));
    done("test_smc_security_build_unassign_description");

    // 0x7307 / Security.dll: [u32 id][u16 len]description (sub_4477d0 reads u32 then a string).
    CHECK(Bytes(silkroad::smc::security::BuildEditDescription(0x01020304u, "xy"), 0x7307,
                {0x04, 0x03, 0x02, 0x01, 0x02, 0x00, 'x', 'y'}));
    CHECK(Bytes(silkroad::smc::security::BuildEditDescription(9, ""), 0x7307, {0x09, 0x00, 0x00, 0x00, 0x00, 0x00}));
    done("test_smc_security_build_edit_description");

    // 0x7400 / Security.dll: [u16 len]query.
    CHECK(Bytes(silkroad::smc::security::BuildQueryUsers("a%b"), 0x7400, {0x03, 0x00, 'a', '%', 'b'}));
    // A string that cannot fit the u16 prefix is refused, not truncated (PutStr's contract).
    CHECK(silkroad::smc::security::BuildQueryUsers(std::string(0x10000, 'q')).opcode == 0);
    CHECK(silkroad::smc::security::BuildAddDescription(std::string(0x10000, 'q'), "").opcode == 0);
    done("test_smc_security_build_query_users_string_edge");

    // 0x7401 / Security.dll: the 0x206-byte dialog record verbatim, and only that size.
    {
        std::vector<uint8_t> record(silkroad::smc::security::kUserRecordSize, 0);
        record[0] = 0x2a;   // jid low byte, so a copy is distinguishable from a re-serialization
        PutField(record, silkroad::smc::security::kRecordUserId, "gm1");
        const silkroad::net::Packet p = silkroad::smc::security::BuildAddUser(record);
        CHECK(Bytes(p, 0x7401, record));
        CHECK(silkroad::smc::security::BuildAddUser(std::vector<uint8_t>(silkroad::smc::security::kUserRecordSize - 1, 0)).opcode == 0);
        CHECK(silkroad::smc::security::BuildAddUser(std::vector<uint8_t>(silkroad::smc::security::kUserRecordSize + 1, 0)).opcode == 0);
    }
    done("test_smc_security_build_add_user");

    // 0x7402 / Security.dll: one u32 user id.
    CHECK(Bytes(silkroad::smc::security::BuildDeleteUser(0x0a), 0x7402, {0x0a, 0x00, 0x00, 0x00}));
    done("test_smc_security_build_delete_user");

    // 0x7403 / Security.dll: the same 0x206-byte record under the change opcode.
    {
        std::vector<uint8_t> record(silkroad::smc::security::kUserRecordSize, 0);
        record[silkroad::smc::security::kRecordSecPrimary] = 3;
        record[silkroad::smc::security::kRecordSecContent] = 4;
        const silkroad::net::Packet p = silkroad::smc::security::BuildChangeUser(record);
        CHECK(Bytes(p, 0x7403, record));
        CHECK(silkroad::smc::security::BuildChangeUser(std::vector<uint8_t>(1, 0)).opcode == 0);
    }
    done("test_smc_security_build_change_user");

    // ---- parsers ---------------------------------------------------------------------------------
    // The seven 0xb30x answers share one undecompiled handler (&LAB_10001ae0): the opcode is checked and
    // the body kept verbatim, so no field can be truncated. The GM answers {01} / {02 00}.
    {
        const std::vector<uint8_t> ok_body = {0x01};
        const std::vector<uint8_t> fail_body = {0x02, 0x00};
        silkroad::smc::security::RawResult raw;
        CHECK(silkroad::smc::security::ParseAddDescriptionResult(Pkt(0xb300, ok_body), raw, why) && raw.body == ok_body);
        CHECK(silkroad::smc::security::ParseDeleteDescriptionResult(Pkt(0xb301, fail_body), raw, why) && raw.body == fail_body);
        CHECK(silkroad::smc::security::ParseAssignDescriptionResult(Pkt(0xb304, fail_body), raw, why) && raw.body == fail_body);
        CHECK(silkroad::smc::security::ParseUnassignDescriptionResult(Pkt(0xb305, ok_body), raw, why) && raw.body == ok_body);
        CHECK(silkroad::smc::security::ParseEditDescriptionResult(Pkt(0xb307, ok_body), raw, why) && raw.body == ok_body);
        // an empty body is still "the answer arrived"
        raw.body = {0x99};
        CHECK(silkroad::smc::security::ParseEditDescriptionResult(Pkt(0xb307, {}), raw, why) && raw.body.empty());
        // each refuses a different opcode with a reason
        why.clear();
        CHECK(!silkroad::smc::security::ParseAddDescriptionResult(Pkt(0xb301, ok_body), raw, why) && !why.empty());
        CHECK(!silkroad::smc::security::ParseDeleteDescriptionResult(Pkt(0xb300, ok_body), raw, why));
        CHECK(!silkroad::smc::security::ParseAssignDescriptionResult(Pkt(0xb305, ok_body), raw, why));
        CHECK(!silkroad::smc::security::ParseUnassignDescriptionResult(Pkt(0xb304, ok_body), raw, why));
        CHECK(!silkroad::smc::security::ParseEditDescriptionResult(Pkt(0xb306, ok_body), raw, why));
    }
    done("test_smc_security_parse_description_results");

    // 0x3306 / Security.dll: the handler calls no read helper, so every body is acceptable.
    {
        silkroad::smc::security::DescriptionRefreshed refreshed;
        CHECK(silkroad::smc::security::ParseDescriptionRefreshed(Pkt(0x3306, {}), refreshed, why) && refreshed.body_size == 0);
        CHECK(silkroad::smc::security::ParseDescriptionRefreshed(Pkt(0x3306, {0x01, 0x02}), refreshed, why) &&
              refreshed.body_size == 2);
        CHECK(!silkroad::smc::security::ParseDescriptionRefreshed(Pkt(0x3307, {}), refreshed, why));
    }
    done("test_smc_security_parse_description_refreshed");

    // 0xb400 / Security.dll: [u8 result] ([u8 error] when 2) [u8 more] (record[0x206][u8 more])*.
    {
        silkroad::smc::security::UserListResult list;
        // empty page
        CHECK(silkroad::smc::security::ParseUserList(Pkt(0xb400, {0x01, 0x00}), list, why));
        CHECK(list.result == 1 && !list.refused() && list.records.empty());
        // one record, fields at the offsets the export reads
        std::vector<uint8_t> rec(silkroad::smc::security::kUserRecordSize, 0);
        rec[0] = 0x2a;
        PutField(rec, silkroad::smc::security::kRecordUserId, "gm1");
        PutField(rec, silkroad::smc::security::kRecordName, "GM One");
        PutField(rec, silkroad::smc::security::kRecordOrg, "ops");
        PutField(rec, silkroad::smc::security::kRecordRole, "admin");
        rec[silkroad::smc::security::kRecordSecPrimary] = 2;
        rec[silkroad::smc::security::kRecordSecContent] = 3;
        PutField(rec, silkroad::smc::security::kRecordIp, "10.0.0.7");
        std::vector<uint8_t> body = {0x01, 0x01};
        body.insert(body.end(), rec.begin(), rec.end());
        body.push_back(0x00);
        CHECK(silkroad::smc::security::ParseUserList(Pkt(0xb400, body), list, why));
        check::eq_u(static_cast<unsigned>(list.records.size()), 1u, "smc_security: 0xb400 record count");
        if (list.records.size() == 1) {
            const silkroad::smc::security::UserRecord &r = list.records[0];
            check::eq_u(silkroad::smc::security::UserRecordId(r), 0x2au, "smc_security: 0xb400 jid");
            check::eq(silkroad::smc::security::UserRecordText(r, silkroad::smc::security::kRecordUserId, 128), "gm1",
                      "smc_security: 0xb400 user id");
            check::eq(silkroad::smc::security::UserRecordText(r, silkroad::smc::security::kRecordName, 16), "GM One",
                      "smc_security: 0xb400 name");
            check::eq(silkroad::smc::security::UserRecordText(r, silkroad::smc::security::kRecordOrg, 128), "ops",
                      "smc_security: 0xb400 org");
            check::eq(silkroad::smc::security::UserRecordText(r, silkroad::smc::security::kRecordRole, 128), "admin",
                      "smc_security: 0xb400 role");
            check::eq(silkroad::smc::security::UserRecordText(r, silkroad::smc::security::kRecordIp, 16), "10.0.0.7",
                      "smc_security: 0xb400 ip");
            check::eq_u(r.raw[silkroad::smc::security::kRecordSecPrimary], 2u, "smc_security: 0xb400 primary");
            check::eq_u(r.raw[silkroad::smc::security::kRecordSecContent], 3u, "smc_security: 0xb400 content");
        }
        // a field with no NUL inside its width is clipped at the width, not read past the record
        std::vector<uint8_t> full(silkroad::smc::security::kUserRecordSize, 'A');
        silkroad::smc::security::UserRecord raw_rec;
        std::copy(full.begin(), full.end(), raw_rec.raw.begin());
        check::eq_u(static_cast<unsigned>(
                        silkroad::smc::security::UserRecordText(raw_rec, silkroad::smc::security::kRecordUserId, 128).size()),
                    128u, "smc_security: record field clipped at its width");
        // refusal: result 2, error code, then the continuation byte retail always reads
        CHECK(silkroad::smc::security::ParseUserList(Pkt(0xb400, {0x02, 0x05, 0x00}), list, why));
        CHECK(list.refused() && list.error_code == 5 && list.records.empty());
        // truncated bodies
        CHECK(!silkroad::smc::security::ParseUserList(Pkt(0xb400, {}), list, why));
        CHECK(!silkroad::smc::security::ParseUserList(Pkt(0xb400, {0x01}), list, why));            // no continuation byte
        CHECK(!silkroad::smc::security::ParseUserList(Pkt(0xb400, {0x02}), list, why));            // no error code
        CHECK(!silkroad::smc::security::ParseUserList(Pkt(0xb400, {0x02, 0x05}), list, why));      // no continuation byte
        std::vector<uint8_t> cut = {0x01, 0x01};
        cut.insert(cut.end(), rec.begin(), rec.end() - 1);                               // 517 of 518 bytes
        CHECK(!silkroad::smc::security::ParseUserList(Pkt(0xb400, cut), list, why));
        std::vector<uint8_t> no_flag = {0x01, 0x01};
        no_flag.insert(no_flag.end(), rec.begin(), rec.end());                           // record, no flag
        CHECK(!silkroad::smc::security::ParseUserList(Pkt(0xb400, no_flag), list, why));
        // wrong opcode
        CHECK(!silkroad::smc::security::ParseUserList(Pkt(0xb401, {0x01, 0x00}), list, why));
        // trailing bytes after the final zero flag are ignored (returns straight after the loop)
        CHECK(silkroad::smc::security::ParseUserList(Pkt(0xb400, {0x01, 0x00, 0xde, 0xad}), list, why));
        CHECK(list.records.empty());
    }
    done("test_smc_security_parse_user_list");

    // 0xb401 / 0xb402 / 0xb403: [u8 result], then [u8 error code] when result == 2 (etc.).
    {
        silkroad::smc::security::AccountResult res;
        CHECK(silkroad::smc::security::ParseAddUserResult(Pkt(0xb401, {0x01}), res, why) && !res.failed() && res.result == 1);
        CHECK(silkroad::smc::security::ParseAddUserResult(Pkt(0xb401, {0x02, 0x03}), res, why) && res.failed() &&
              res.error_code == 3);
        CHECK(!silkroad::smc::security::ParseAddUserResult(Pkt(0xb401, {}), res, why));
        CHECK(!silkroad::smc::security::ParseAddUserResult(Pkt(0xb401, {0x02}), res, why));
        CHECK(!silkroad::smc::security::ParseAddUserResult(Pkt(0xb402, {0x01}), res, why));
        CHECK(silkroad::smc::security::ParseDeleteUserResult(Pkt(0xb402, {0x01}), res, why) && !res.failed());
        CHECK(silkroad::smc::security::ParseDeleteUserResult(Pkt(0xb402, {0x02, 0x01}), res, why) && res.error_code == 1);
        CHECK(!silkroad::smc::security::ParseDeleteUserResult(Pkt(0xb402, {}), res, why));
        CHECK(!silkroad::smc::security::ParseDeleteUserResult(Pkt(0xb402, {0x02}), res, why));
        CHECK(!silkroad::smc::security::ParseDeleteUserResult(Pkt(0xb403, {0x01}), res, why));
        CHECK(silkroad::smc::security::ParseChangeUserResult(Pkt(0xb403, {0x01}), res, why) && !res.failed());
        CHECK(silkroad::smc::security::ParseChangeUserResult(Pkt(0xb403, {0x02, 0x09}), res, why) && res.error_code == 9);
        CHECK(!silkroad::smc::security::ParseChangeUserResult(Pkt(0xb403, {}), res, why));
        CHECK(!silkroad::smc::security::ParseChangeUserResult(Pkt(0xb403, {0x02}), res, why));
        CHECK(!silkroad::smc::security::ParseChangeUserResult(Pkt(0xb401, {0x01}), res, why));
        // trailing bytes are ignored, as retail returns after the two bytes it reads
        CHECK(silkroad::smc::security::ParseAddUserResult(Pkt(0xb401, {0x01, 0xff, 0xff}), res, why));
        CHECK(silkroad::smc::security::ParseDeleteUserResult(Pkt(0xb402, {0x02, 0x01, 0x7f}), res, why) &&
              res.error_code == 1);
    }
    done("test_smc_security_parse_account_results");

    // Server-provided record text printed in human-readable mode is neutralised.
    {
        silkroad::smc::security::UserRecord rec;
        const std::string evil = "\x1b[31m";
        std::copy(evil.begin(), evil.end(), rec.raw.begin() + silkroad::smc::security::kRecordUserId);
        check::eq(silkroad::smc::SafeText(silkroad::smc::security::UserRecordText(rec, silkroad::smc::security::kRecordUserId, 128)),
                  "\\x1b[31m", "smc_security: safe text");
    }
    done("test_smc_security_safe_text");

    return 0;
}
