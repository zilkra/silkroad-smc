// SR_UserEdit codec: the relayed 0x4007 edits, the direct 0x7411 account lookup and the three answers
// (docs/plugins/SR_UserEdit.md; export lines cited in the codec).
#include "check.h"
#include "silkroad/smc/plugins/sr_user_edit.h"

#include <cstdint>
#include <string>
#include <vector>

namespace {

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

bool BodyIs(const silkroad::net::Packet &p, uint16_t op, const std::vector<uint8_t> &want, const char *what) {
    check::eq_u(p.opcode, op, what);
    check::is_true(p.body == want, what);
    return p.body == want;
}

// ---- builders -----------------------------------------------------------------------------------

// 0x7411 with [u16 len]user only.
void test_sr_user_edit_build_account_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_edit::BuildAccountLookup("u");
    std::vector<uint8_t> want = {1, 0, 'u'};
    BodyIs(p, 0x7411, want, "sr_user_edit account golden");
}

// and -- opcode, two selectors, the name.
void test_sr_user_edit_build_char_golden() {
    const silkroad::net::Packet lookup = silkroad::smc::sr_user_edit::BuildCharLookup(1, 2, "ab");
    std::vector<uint8_t> want = {1, 2, 2, 0, 'a', 'b'};
    BodyIs(lookup, 0x4007, want, "sr_user_edit lookup golden");
    const silkroad::net::Packet del = silkroad::smc::sr_user_edit::BuildCharDelete(1, 2, "ab");
    BodyIs(del, 0x4007, want, "sr_user_edit delete golden");
}

// the same shape, then the eight object fields.
void test_sr_user_edit_build_delete_full_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_edit::BuildCharDeleteFull(
        1, 2, "ab", {silkroad::smc::sr_user_edit::BytePart(0xaa), silkroad::smc::sr_user_edit::BytePart(0xbb)});
    std::vector<uint8_t> want = {1, 2, 2, 0, 'a', 'b', 0xaa, 0xbb};
    BodyIs(p, 0x4007, want, "sr_user_edit delete-full golden");
}

// opcode, two selectors, the name string, then the three object fields (CAPTURE_GATED widths).
void test_sr_user_edit_build_char_edit_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_edit::BuildCharEdit(
        1, 2, "ab", {silkroad::smc::sr_user_edit::NumberPart(4, 0x11223344u)});
    std::vector<uint8_t> want = {1, 2, 2, 0, 'a', 'b', 0x44, 0x33, 0x22, 0x11};
    BodyIs(p, 0x4007, want, "sr_user_edit char-edit golden");
}

// 0x4007, 01, 00, string, u16, u32, u32, u32, u16.
void test_sr_user_edit_build_record_edit_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_edit::BuildRecordEdit("x", 0x0102, 0x03040506u, 0x0708090au,
                                                             0x0b0c0d0eu, 0x0f10);
    std::vector<uint8_t> want = {0x01, 0x00, 1, 0, 'x', 0x02, 0x01, 0x06, 0x05, 0x04, 0x03, 0x0a, 0x09,
                                 0x08, 0x07, 0x0e, 0x0d, 0x0c, 0x0b, 0x10, 0x0f};
    BodyIs(p, 0x4007, want, "sr_user_edit record-edit golden");
}

// the literal opcode, three selectors, the serial text.
void test_sr_user_edit_build_item_edit_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_edit::BuildItemEdit(1, 2, 3, "7");
    std::vector<uint8_t> want = {1, 2, 3, 1, 0, '7'};
    BodyIs(p, 0x4007, want, "sr_user_edit item-edit golden");
}

// and -- opcode, three selectors, the serial, then one field.
void test_sr_user_edit_build_item_tail_golden() {
    const silkroad::net::Packet del = silkroad::smc::sr_user_edit::BuildItemDelete(
        1, 2, 3, "7", {silkroad::smc::sr_user_edit::BytePart(0x55)});
    std::vector<uint8_t> want = {1, 2, 3, 1, 0, '7', 0x55};
    BodyIs(del, 0x4007, want, "sr_user_edit item-delete golden");
    const silkroad::net::Packet add = silkroad::smc::sr_user_edit::BuildAddItem(
        1, 2, 3, "7", {silkroad::smc::sr_user_edit::BytePart(0x55)});
    BodyIs(add, 0x4007, want, "sr_user_edit add-item golden");
}

// opcode, two selectors, the object fields, then the new name.
void test_sr_user_edit_build_rename_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_edit::BuildRenameChar(
        1, 2, {silkroad::smc::sr_user_edit::BytePart(9), silkroad::smc::sr_user_edit::BytePart(8)}, "New");
    std::vector<uint8_t> want = {1, 2, 9, 8, 3, 0, 'N', 'e', 'w'};
    BodyIs(p, 0x4007, want, "sr_user_edit rename golden");
}

// selectors, then one / three strings.
void test_sr_user_edit_build_guild_and_nick_golden() {
    const silkroad::net::Packet g = silkroad::smc::sr_user_edit::BuildGuildLookup(4, 5, "G");
    std::vector<uint8_t> want = {4, 5, 1, 0, 'G'};
    BodyIs(g, 0x4007, want, "sr_user_edit guild golden");
    const silkroad::net::Packet n = silkroad::smc::sr_user_edit::BuildMemberNick(6, 7, {"a", "b", "c"});
    std::vector<uint8_t> more = {6, 7, 1, 0, 'a', 1, 0, 'b', 1, 0, 'c'};
    BodyIs(n, 0x4007, more, "sr_user_edit member-nick golden");
}

// two selectors, two strings, u8, u32 (`long`), u16, u32 = 11 tail bytes.
void test_sr_user_edit_build_numeric_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_edit::BuildNumericEdit(1, 2, "a", "b", 3, 0x01020304u, 0xaabb, 0x11u);
    std::vector<uint8_t> want = {1,    2,    1,    0,    'a',  1,    0,    'b',  3,
                                 0x04, 0x03, 0x02, 0x01, 0xbb, 0xaa, 0x11, 0x00, 0x00, 0x00};
    BodyIs(p, 0x4007, want, "sr_user_edit numeric golden");
    check::eq_u(static_cast<unsigned>(p.body.size() - 8), 11, "sr_user_edit numeric tail is 11 bytes");
}

// A width that is not 1/2/4/8 and a name that does not fit the u16 prefix are both refused.
void test_sr_user_edit_build_rejects_bad_fields() {
    const silkroad::net::Packet bad_width = silkroad::smc::sr_user_edit::BuildEdit({silkroad::smc::sr_user_edit::NumberPart(3, 1)});
    check::eq_u(bad_width.opcode, 0, "sr_user_edit bad width refused");
    const silkroad::net::Packet big =
        silkroad::smc::sr_user_edit::BuildCharLookup(1, 2, std::string(0x10000, 'x'));
    check::eq_u(big.opcode, 0, "sr_user_edit oversize name refused");
}

// ---- answers ------------------------------------------------------------------------------------

// &LAB_100018a0 was never decompiled: nothing is read, so every body parses and none is truncated.
void test_sr_user_edit_parse_edit_raw() {
    silkroad::smc::sr_user_edit::EditResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x8007, {1, 2, 3}), r, why),
                   "sr_user_edit 0x8007 parse");
    check::is_true(r.body == std::vector<uint8_t>({1, 2, 3}), "sr_user_edit 0x8007 body");
    silkroad::smc::sr_user_edit::EditResult empty;
    check::is_true(silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x8007, {}), empty, why),
                   "sr_user_edit 0x8007 empty body");
    check::is_true(!silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x4007, {1}), r, why),
                   "sr_user_edit 0x8007 wrong opcode");
    check::is_true(!why.empty(), "sr_user_edit 0x8007 wrong opcode reason");
}

void test_sr_user_edit_parse_account_raw() {
    silkroad::smc::sr_user_edit::AccountResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_edit::ParseAccountResult(Pkt(0xb411, {0xde, 0xad}), r, why),
                   "sr_user_edit 0xb411 parse");
    check::is_true(r.body == std::vector<uint8_t>({0xde, 0xad}), "sr_user_edit 0xb411 body");
    check::is_true(!silkroad::smc::sr_user_edit::ParseAccountResult(Pkt(0x8007, {1}), r, why),
                   "sr_user_edit 0xb411 wrong opcode");
}

// console-session.md c3: {u8 02, u16 target, u16 inner opcode}; every cut inside the five bytes fails.
void test_sr_user_edit_parse_relay_failure() {
    silkroad::smc::sr_user_edit::RelayError f;
    std::string why;
    check::is_true(silkroad::smc::sr_user_edit::ParseRelayError(Pkt(0xb203, {2, 0x34, 0x12, 0x07, 0x40}), f, why),
                   "sr_user_edit relay failure parse");
    check::eq_u(f.body_id, 0x1234, "sr_user_edit relay failure body");
    check::eq_u(f.opcode, 0x4007, "sr_user_edit relay failure opcode");
    const std::vector<uint8_t> full = {2, 0x34, 0x12, 0x07, 0x40};
    int accepted = 0;
    for (size_t cut = 0; cut < full.size(); ++cut) {
        silkroad::smc::sr_user_edit::RelayError r;
        if (silkroad::smc::sr_user_edit::ParseRelayError(
                Pkt(0xb203, std::vector<uint8_t>(full.begin(), full.begin() + static_cast<long>(cut))), r,
                why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0, "sr_user_edit relay failure truncated bodies accepted");
    check::is_true(!silkroad::smc::sr_user_edit::ParseRelayError(Pkt(0xb203, {1, 0, 0, 0, 0}), f, why),
                   "sr_user_edit relay failure not a failure");
}

}  // namespace

int run_smc_sr_user_edit_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_sr_user_edit_build_account_golden(); done("test_sr_user_edit_build_account_golden");
    test_sr_user_edit_build_char_golden(); done("test_sr_user_edit_build_char_golden");
    test_sr_user_edit_build_delete_full_golden(); done("test_sr_user_edit_build_delete_full_golden");
    test_sr_user_edit_build_char_edit_golden(); done("test_sr_user_edit_build_char_edit_golden");
    test_sr_user_edit_build_record_edit_golden(); done("test_sr_user_edit_build_record_edit_golden");
    test_sr_user_edit_build_item_edit_golden(); done("test_sr_user_edit_build_item_edit_golden");
    test_sr_user_edit_build_item_tail_golden(); done("test_sr_user_edit_build_item_tail_golden");
    test_sr_user_edit_build_rename_golden(); done("test_sr_user_edit_build_rename_golden");
    test_sr_user_edit_build_guild_and_nick_golden();
    done("test_sr_user_edit_build_guild_and_nick_golden");
    test_sr_user_edit_build_numeric_golden(); done("test_sr_user_edit_build_numeric_golden");
    test_sr_user_edit_build_rejects_bad_fields(); done("test_sr_user_edit_build_rejects_bad_fields");
    test_sr_user_edit_parse_edit_raw(); done("test_sr_user_edit_parse_edit_raw");
    test_sr_user_edit_parse_account_raw(); done("test_sr_user_edit_parse_account_raw");
    test_sr_user_edit_parse_relay_failure(); done("test_sr_user_edit_parse_relay_failure");
    return 0;
}
