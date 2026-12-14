// SR_UserEdit codec: the relayed 0x4007 edits, the direct 0x7411 account lookup and the three answers
// (docs/plugins/SR_UserEdit.md; export lines cited in the codec).
#include "check.h"
#include "cli.h"
#include "plugins/sr_user_edit_verbs.h"
#include "silkroad/smc/plugins/sr_user_edit.h"

#include <cstdint>
#include <sstream>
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

namespace edit = silkroad::smc::sr_user_edit;

// Lookup is mode 0, delete is mode 1 page 2 (SR_UserEdit.dll FUN_1000edd0, FUN_1000f7c0).
void test_sr_user_edit_build_char_golden() {
    BodyIs(edit::BuildCharLookup(0, 3, "ab"), 0x4007, {0, 3, 2, 0, 'a', 'b'}, "sr_user_edit lookup golden");
    BodyIs(edit::BuildCharDelete(1, 2, "ab"), 0x4007, {1, 2, 2, 0, 'a', 'b'}, "sr_user_edit delete golden");
}

// A lookup must never be able to write, and a delete must be exactly (1, 2): the old builders took any selector.
void test_sr_user_edit_lookup_cannot_write() {
    check::eq_u(edit::BuildCharLookup(1, 2, "ab").opcode, 0, "sr_user_edit lookup with the delete selector refused");
    check::eq_u(edit::BuildCharLookup(1, 3, "ab").opcode, 0, "sr_user_edit lookup with the stat-edit selector refused");
    check::eq_u(edit::BuildGuildLookup(1, 0xd, "G").opcode, 0, "sr_user_edit guild lookup with a write mode refused");
    check::eq_u(edit::BuildCharDelete(0, 2, "ab").opcode, 0, "sr_user_edit delete in read mode refused");
    check::eq_u(edit::BuildCharDelete(1, 3, "ab").opcode, 0, "sr_user_edit delete with the stat page refused");
}

// FUN_1000f8b0: mode 1, page 3, name, u8, u8, u16, u16, u16, u32, u64, u64. Hand-derived from the retail widths.
void test_sr_user_edit_build_char_stat_golden() {
    const silkroad::net::Packet p = edit::BuildCharStatEdit("ab", 0x11, 0x22, 0x3344, 0x5566, 0x7788, 0x99aabbccu,
                                                            0x0102030405060708ull, 0x1112131415161718ull);
    std::vector<uint8_t> want = {1,    3,    2,    0,    'a',  'b',  0x11, 0x22, 0x44, 0x33, 0x66, 0x55,
                                 0x88, 0x77, 0xcc, 0xbb, 0xaa, 0x99, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03,
                                 0x02, 0x01, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11};
    BodyIs(p, 0x4007, want, "sr_user_edit char-stat golden");
    check::eq_u(static_cast<unsigned>(p.body.size() - 6), 28, "sr_user_edit char-stat tail is 28 bytes");
}

// PK edit (1, 6): the name, then u8, u16, u32.
void test_sr_user_edit_build_char_edit_golden() {
    const silkroad::net::Packet p =
        edit::BuildCharEdit(1, 6, "ab", {edit::NumberPart(1, 1), edit::NumberPart(2, 0x0203), edit::NumberPart(4, 0x04050607u)});
    std::vector<uint8_t> want = {1, 6, 2, 0, 'a', 'b', 1, 0x03, 0x02, 0x07, 0x06, 0x05, 0x04};
    BodyIs(p, 0x4007, want, "sr_user_edit pk-edit golden");
}

// 0x4007, 01, 00, string, u16, u32, u32, u32, u16.
void test_sr_user_edit_build_record_edit_golden() {
    const silkroad::net::Packet p = edit::BuildRecordEdit("x", 0x0102, 0x03040506u, 0x0708090au, 0x0b0c0d0eu, 0x0f10);
    std::vector<uint8_t> want = {0x01, 0x00, 1, 0, 'x', 0x02, 0x01, 0x06, 0x05, 0x04, 0x03, 0x0a, 0x09,
                                 0x08, 0x07, 0x0e, 0x0d, 0x0c, 0x0b, 0x10, 0x0f};
    BodyIs(p, 0x4007, want, "sr_user_edit record-edit golden");
}

// Item search: by owner name (sub 1, text) or by serial (sub 3, an 8-byte number, not text).
void test_sr_user_edit_build_item_search_golden() {
    BodyIs(edit::BuildItemSearch(9, "ab"), 0x4007, {0, 9, 1, 2, 0, 'a', 'b'}, "sr_user_edit item-search by name golden");
    BodyIs(edit::BuildItemSearchBySerial(0x13, 0x0102030405060708ull), 0x4007,
           {0, 0x13, 3, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01}, "sr_user_edit item-search by serial golden");
    BodyIs(edit::BuildItemSearch(0xb, "G"), 0x4007, {0, 0xb, 1, 1, 0, 'G'}, "sr_user_edit guild storage search golden");
    check::eq_u(edit::BuildItemSearch(2, "ab").opcode, 0, "sr_user_edit item-search page that is no item page refused");
    check::eq_u(edit::BuildItemSearchBySerial(0xc, 1).opcode, 0, "sr_user_edit serial search page refused");
}

// Item delete: the OWNER name, then u8 slot, u32, u64 for a character item; only the u8 for guild storage.
void test_sr_user_edit_build_item_tail_golden() {
    const silkroad::net::Packet del = edit::BuildItemDelete(
        1, 9, 1, "ab", {edit::NumberPart(1, 5), edit::NumberPart(4, 0x11223344u), edit::NumberPart(8, 0x0102030405060708ull)});
    std::vector<uint8_t> want = {1,    9,    1,    2,    0,    'a',  'b',  5,    0x44, 0x33,
                                 0x22, 0x11, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01};
    BodyIs(del, 0x4007, want, "sr_user_edit item-delete golden");
    const silkroad::net::Packet guild = edit::BuildItemDelete(1, 0xb, 1, "G", {edit::NumberPart(1, 5)});
    BodyIs(guild, 0x4007, {1, 0xb, 1, 1, 0, 'G', 5}, "sr_user_edit guild item-delete golden");
    const silkroad::net::Packet add = edit::BuildAddItem(1, 9, 2, "ab", {edit::BytePart(0x55)});
    BodyIs(add, 0x4007, {1, 9, 2, 2, 0, 'a', 'b', 0x55}, "sr_user_edit add-item golden");
}

// Rename (1, 1): u32 user JID, u32 0, u32 character id, old name, new name.
void test_sr_user_edit_build_rename_golden() {
    const silkroad::net::Packet p = edit::BuildRenameChar(
        1, 1, {edit::NumberPart(4, 0x01020304u), edit::NumberPart(4, 0), edit::NumberPart(4, 7), edit::TextPart("Old")},
        "New");
    std::vector<uint8_t> want = {1, 1, 4, 3, 2, 1, 0, 0, 0, 0, 7, 0, 0, 0, 3, 0, 'O', 'l', 'd', 3, 0, 'N', 'e', 'w'};
    BodyIs(p, 0x4007, want, "sr_user_edit rename golden");
}

// Guild lookup (0, 0xd) and the member nickname (1, 0xd): guild, character, nickname.
void test_sr_user_edit_build_guild_and_nick_golden() {
    BodyIs(edit::BuildGuildLookup(0, 0xd, "G"), 0x4007, {0, 0xd, 1, 0, 'G'}, "sr_user_edit guild golden");
    BodyIs(edit::BuildMemberNick(1, 0xd, {"a", "b", "c"}), 0x4007, {1, 0xd, 1, 0, 'a', 1, 0, 'b', 1, 0, 'c'},
           "sr_user_edit member-nick golden");
}

// Guild edit (1, 4): two strings, then u8, u32, u32, u32 = 13 tail bytes. The old builder wrote the third number as 2 bytes.
void test_sr_user_edit_build_numeric_golden() {
    const silkroad::net::Packet p = edit::BuildNumericEdit("a", "b", 3, 0x01020304u, 0xaabbccddu, 0x11u);
    std::vector<uint8_t> want = {1,    4,    1,    0,    'a',  1,    0,    'b',  3,    0x04, 0x03, 0x02,
                                 0x01, 0xdd, 0xcc, 0xbb, 0xaa, 0x11, 0x00, 0x00, 0x00};
    BodyIs(p, 0x4007, want, "sr_user_edit numeric golden");
    check::eq_u(static_cast<unsigned>(p.body.size() - 8), 13, "sr_user_edit numeric tail is 13 bytes");
}

// The console verbs of the plugin: the readers are registered as reads, the writers as writes, and no verb takes
// selector bytes (the old `send`, `item-edit`, `numeric`, `char-edit`, `item-delete`, `add-item` verbs are gone).
void test_sr_user_edit_verb_registration() {
    silkroad::smc::sr_user_edit::RegisterSrUserEditVerbs();
    char arg0[] = "smc";
    char arg1[] = "sr-user-edit";
    char arg2[] = "help";
    char *argv[] = {arg0, arg1, arg2, nullptr};
    std::ostringstream out;
    check::eq_u(static_cast<unsigned>(silkroad::smc::RunCli(3, argv, out)), 0, "sr_user_edit help exit code");
    const std::string text = out.str();
    for (const char *read : {"account", "lookup", "char-info", "characters", "guild-info", "member-nick-lookup", "guild", "item-search"}) {
        const std::string line = std::string("  ") + read + "\n";
        check::is_true(text.find(line) != std::string::npos, read);
    }
    for (const char *write : {"delete", "rename", "member-nick"}) {
        const std::string line = std::string("  ") + write + "  (write: needs --yes)\n";
        check::is_true(text.find(line) != std::string::npos, write);
    }
    for (const char *gone : {"send", "item-edit", "numeric", "char-edit", "item-delete", "add-item"}) {
        check::is_true(text.find(std::string("  ") + gone + "\n") == std::string::npos &&
                           text.find(std::string("  ") + gone + "  (") == std::string::npos,
                       gone);
    }
}

// A width that is not 1/2/4/8 and a name that does not fit the u16 prefix are both refused.
void test_sr_user_edit_build_rejects_bad_fields() {
    const silkroad::net::Packet bad_width = silkroad::smc::sr_user_edit::BuildEdit({silkroad::smc::sr_user_edit::NumberPart(3, 1)});
    check::eq_u(bad_width.opcode, 0, "sr_user_edit bad width refused");
    const silkroad::net::Packet big =
        silkroad::smc::sr_user_edit::BuildCharLookup(0, 3, std::string(0x10000, 'x'));
    check::eq_u(big.opcode, 0, "sr_user_edit oversize name refused");
}

// ---- answers ------------------------------------------------------------------------------------

// FUN_100018a0: [u8 result]; 2 -> [u8 error code]; otherwise [u8 mode][u8 page][payload]. The old parser read nothing.
void test_sr_user_edit_parse_edit_header() {
    silkroad::smc::sr_user_edit::EditResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x8007, {0, 1, 3, 0xaa, 0xbb}), r, why),
                   "sr_user_edit 0x8007 parse");
    check::is_true(!r.failed, "sr_user_edit 0x8007 not failed");
    check::eq_u(r.mode, 1, "sr_user_edit 0x8007 mode");
    check::eq_u(r.page, 3, "sr_user_edit 0x8007 page");
    check::is_true(r.payload == std::vector<uint8_t>({0xaa, 0xbb}), "sr_user_edit 0x8007 payload");
    check::is_true(silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x8007, {2, 6}), r, why), "sr_user_edit 0x8007 failure parse");
    check::is_true(r.failed, "sr_user_edit 0x8007 failed");
    check::eq_u(r.error_code, 6, "sr_user_edit 0x8007 error code");
    check::is_true(!silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x8007, {}), r, why), "sr_user_edit 0x8007 empty body");
    check::is_true(!silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x8007, {2}), r, why), "sr_user_edit 0x8007 cut error code");
    check::is_true(!silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x8007, {0, 1}), r, why), "sr_user_edit 0x8007 cut page");
    check::is_true(!silkroad::smc::sr_user_edit::ParseEditResult(Pkt(0x4007, {1}), r, why), "sr_user_edit 0x8007 wrong opcode");
    check::is_true(!why.empty(), "sr_user_edit 0x8007 wrong opcode reason");
}

// FUN_10015460: [u8 result]; 2 -> [u8 code]; otherwise the user JID (u32) follows.
void test_sr_user_edit_parse_account_header() {
    silkroad::smc::sr_user_edit::AccountResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_edit::ParseAccountResult(Pkt(0xb411, {1, 4, 0, 0, 0}), r, why),
                   "sr_user_edit 0xb411 parse");
    check::is_true(!r.failed, "sr_user_edit 0xb411 not failed");
    check::eq_u(r.jid, 4, "sr_user_edit 0xb411 jid");
    check::is_true(r.body == std::vector<uint8_t>({1, 4, 0, 0, 0}), "sr_user_edit 0xb411 body");
    check::is_true(!silkroad::smc::sr_user_edit::ParseAccountResult(Pkt(0xb411, {1, 4, 0, 0}), r, why), "sr_user_edit 0xb411 cut jid");
    check::is_true(silkroad::smc::sr_user_edit::ParseAccountResult(Pkt(0xb411, {2, 1}), r, why), "sr_user_edit 0xb411 failure parse");
    check::is_true(r.failed, "sr_user_edit 0xb411 failed");
    check::eq_u(r.error_code, 1, "sr_user_edit 0xb411 error code");
    check::is_true(!silkroad::smc::sr_user_edit::ParseAccountResult(Pkt(0xb411, {2}), r, why), "sr_user_edit 0xb411 cut code");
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
    test_sr_user_edit_lookup_cannot_write(); done("test_sr_user_edit_lookup_cannot_write");
    test_sr_user_edit_build_char_stat_golden(); done("test_sr_user_edit_build_char_stat_golden");
    test_sr_user_edit_build_char_edit_golden(); done("test_sr_user_edit_build_char_edit_golden");
    test_sr_user_edit_build_record_edit_golden(); done("test_sr_user_edit_build_record_edit_golden");
    test_sr_user_edit_build_item_search_golden(); done("test_sr_user_edit_build_item_search_golden");
    test_sr_user_edit_build_item_tail_golden(); done("test_sr_user_edit_build_item_tail_golden");
    test_sr_user_edit_build_rename_golden(); done("test_sr_user_edit_build_rename_golden");
    test_sr_user_edit_build_guild_and_nick_golden();
    done("test_sr_user_edit_build_guild_and_nick_golden");
    test_sr_user_edit_build_numeric_golden(); done("test_sr_user_edit_build_numeric_golden");
    test_sr_user_edit_build_rejects_bad_fields(); done("test_sr_user_edit_build_rejects_bad_fields");
    test_sr_user_edit_verb_registration(); done("test_sr_user_edit_verb_registration");
    test_sr_user_edit_parse_edit_header(); done("test_sr_user_edit_parse_edit_header");
    test_sr_user_edit_parse_account_header(); done("test_sr_user_edit_parse_account_header");
    test_sr_user_edit_parse_relay_failure(); done("test_sr_user_edit_parse_relay_failure");
    return 0;
}
