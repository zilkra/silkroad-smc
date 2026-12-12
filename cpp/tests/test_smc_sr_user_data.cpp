// SR_UserData codec: the relayed page requests and the five answer bodies
// (docs/plugins/SR_UserData.md; export lines cited in the codec).
#include "check.h"
#include "silkroad/net/byte_transport.h"
#include "cli.h"
#include "silkroad/smc/link.h"
#include "silkroad/smc/plugins/sr_user_data.h"
#include "plugins/sr_user_data_verbs.h"

#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

namespace {

void PushU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PushU32(std::vector<uint8_t> &b, uint32_t v) {
    for (int shift = 0; shift < 32; shift += 8) b.push_back(static_cast<uint8_t>(v >> shift));
}

void PushU64(std::vector<uint8_t> &b, uint64_t v) {
    for (int shift = 0; shift < 64; shift += 8) b.push_back(static_cast<uint8_t>(v >> shift));
}

void PushStr(std::vector<uint8_t> &b, const std::string &s) {
    PushU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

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

// 4, 0, serial, "", "", "SMC", 0x32.
void test_sr_user_data_build_history_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_data::BuildHistoryBySerial("123");
    std::vector<uint8_t> want = {4, 0, 3, 0, '1', '2', '3', 0, 0, 0, 0, 3, 0, 'S', 'M', 'C',
                                 0x32, 0, 0, 0};
    BodyIs(p, 0x4001, want, "sr_user_data history golden");
}

// page, name, four raw bytes.
void test_sr_user_data_build_detail_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_data::BuildCharDetail(1, "ab", 0x11223344u);
    std::vector<uint8_t> want = {1, 2, 0, 'a', 'b', 0x44, 0x33, 0x22, 0x11};
    BodyIs(p, 0x4002, want, "sr_user_data detail golden");
}

// mode, then [u16 len]nickname.
void test_sr_user_data_build_nick_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_data::BuildNickSearch(2, "nk");
    std::vector<uint8_t> want = {2, 2, 0, 'n', 'k'};
    BodyIs(p, 0x4008, want, "sr_user_data nick golden");
}

// the two-byte opcode, one selector byte, then the name.
void test_sr_user_data_build_name_search_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_data::BuildNameSearch(0x4003, 7, "abc");
    std::vector<uint8_t> want = {7, 3, 0, 'a', 'b', 'c'};
    BodyIs(p, 0x4003, want, "sr_user_data name search golden");
}

// selector, key, then the opcode slot re-appended (2 bytes, CAPTURE_GATED).
void test_sr_user_data_build_item_search_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_data::BuildItemSearch(0x4006, 1, "k");
    std::vector<uint8_t> want = {1, 1, 0, 'k', 0x06, 0x40};
    BodyIs(p, 0x4006, want, "sr_user_data item search golden");
}

// the page-7 selector re-appends the opcode slot (2 bytes) after the name.
void test_sr_user_data_build_char_item_golden() {
    const silkroad::net::Packet plain = silkroad::smc::sr_user_data::BuildCharItemSearch(0x4005, 7, "ab", false);
    std::vector<uint8_t> want = {7, 2, 0, 'a', 'b'};
    BodyIs(plain, 0x4005, want, "sr_user_data char-item golden");
    const silkroad::net::Packet page7 = silkroad::smc::sr_user_data::BuildCharItemSearch(0x4005, 7, "ab", true);
    std::vector<uint8_t> more = {7, 2, 0, 'a', 'b', 0x05, 0x40};
    BodyIs(page7, 0x4005, more, "sr_user_data char-item page7 golden");
}

// opcode, selector, eight raw bytes.
void test_sr_user_data_build_siege_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_data::BuildSiegeSearch(0x4009, 1, 0x0102030405060708ull);
    std::vector<uint8_t> want = {1, 8, 7, 6, 5, 4, 3, 2, 1};
    BodyIs(p, 0x4009, want, "sr_user_data siege golden");
}

// opcode, then the two combo bytes.
void test_sr_user_data_build_refresh_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_data::BuildTwoKeyRefresh(0x400a, 3, 4);
    std::vector<uint8_t> want = {3, 4};
    BodyIs(p, 0x400a, want, "sr_user_data refresh golden");
}

// A name that does not fit the u16 prefix is refused (empty packet).
void test_sr_user_data_build_rejects_oversize() {
    const std::string big(0x10000, 'x');
    const silkroad::net::Packet p = silkroad::smc::sr_user_data::BuildNameSearch(0x4003, 1, big);
    check::eq_u(p.opcode, 0, "sr_user_data oversize name refused");
}

// ---- page 1 (FUN_1000ea60) ------------------------------------------------------

uint32_t FloatBits(float v) {
    uint32_t bits = 0;
    std::memcpy(&bits, &v, sizeof(bits));
    return bits;
}

std::vector<uint8_t> UserPageBody() {
    std::vector<uint8_t> b;
    b.push_back(1);                    // result
    b.push_back(1);                    // page
    b.push_back(9);                    // a
    PushStr(b, "Hero");                // ref_code
    PushStr(b, "EU");                  // b
    b.push_back(2);                    // level
    b.push_back(3);                    // max_level
    PushU64(b, 1000);                  // exp
    PushU32(b, 4);                     // skill_exp
    PushU16(b, 5);                     // strength
    PushU16(b, 6);                     // intellect
    PushU64(b, 2000);                  // gold
    PushU32(b, 7);                     // skill_points
    PushU16(b, 8);                     // j
    b.push_back(10);                   // hwan_count
    PushU32(b, 11);                    // hp
    PushU32(b, 12);                    // mp
    PushStr(b, "n-text");              // region_name
    PushU16(b, 13);                    // region
    PushU32(b, 14);                    // pos_x
    PushU32(b, 15);                    // pos_y
    PushU32(b, 16);                    // pos_z
    b.push_back(17);                   // s
    PushU16(b, 18);                    // t
    PushU32(b, 19);                    // u
    PushStr(b, "v");                   // last_logout
    PushStr(b, "w");                   // w
    PushStr(b, "x");                   // x
    b.push_back(20);                   // y
    b.push_back(21);                   // z
    PushU32(b, 22);                    // aa
    PushU32(b, 23);                    // ab
    PushU32(b, 24);                    // ac
    return b;
}

void test_sr_user_data_parse_page1_golden() {
    silkroad::smc::sr_user_data::PageDataResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParsePageData(Pkt(0x8002, UserPageBody()), r, why),
                   "sr_user_data page1 parse");
    check::eq(why, "", "sr_user_data page1 reason");
    check::eq_u(r.result, 1, "sr_user_data page1 result");
    check::is_true(!r.failed, "sr_user_data page1 ok");
    check::eq_u(r.page, 1, "sr_user_data page1 number");
    check::is_true(r.has_user_page, "sr_user_data page1 decoded");
    check::eq_u(r.user.a, 9, "sr_user_data page1 a");
    check::eq(r.user.ref_code, "Hero", "sr_user_data page1 ref_code");
    check::eq(r.user.b, "EU", "sr_user_data page1 b");
    check::eq_u(r.user.level, 2, "sr_user_data page1 level");
    check::eq_u(r.user.max_level, 3, "sr_user_data page1 max_level");
    check::is_true(r.user.exp == 1000, "sr_user_data page1 exp");
    check::eq_u(r.user.skill_exp, 4, "sr_user_data page1 skill_exp");
    check::eq_u(r.user.strength, 5, "sr_user_data page1 strength");
    check::eq_u(r.user.intellect, 6, "sr_user_data page1 intellect");
    check::is_true(r.user.gold == 2000, "sr_user_data page1 gold");
    check::eq_u(r.user.skill_points, 7, "sr_user_data page1 skill_points");
    check::eq_u(r.user.j, 8, "sr_user_data page1 j");
    check::eq_u(r.user.hwan_count, 10, "sr_user_data page1 hwan_count");
    check::eq_u(r.user.hp, 11, "sr_user_data page1 hp");
    check::eq_u(r.user.mp, 12, "sr_user_data page1 mp");
    check::eq(r.user.region_name, "n-text", "sr_user_data page1 region_name");
    check::eq_u(r.user.region, 13, "sr_user_data page1 region");
    check::eq_u(FloatBits(r.user.pos_x), 14, "sr_user_data page1 pos_x");
    check::eq_u(FloatBits(r.user.pos_y), 15, "sr_user_data page1 pos_y");
    check::eq_u(FloatBits(r.user.pos_z), 16, "sr_user_data page1 pos_z");
    check::eq_u(r.user.s, 17, "sr_user_data page1 s");
    check::eq_u(r.user.t, 18, "sr_user_data page1 t");
    check::eq_u(r.user.u, 19, "sr_user_data page1 u");
    check::eq(r.user.last_logout, "v", "sr_user_data page1 last_logout");
    check::eq(r.user.w, "w", "sr_user_data page1 w");
    check::eq(r.user.x, "x", "sr_user_data page1 x");
    check::eq_u(r.user.y, 20, "sr_user_data page1 y");
    check::eq_u(r.user.z, 21, "sr_user_data page1 z");
    check::eq_u(r.user.aa, 22, "sr_user_data page1 aa");
    check::eq_u(r.user.ab, 23, "sr_user_data page1 ab");
    check::eq_u(r.user.ac, 24, "sr_user_data page1 ac");
}

// FUN_1000ea60 reads every field; a cut inside any of them is a truncation.
void test_sr_user_data_parse_page1_every_truncation_fails() {
    const std::vector<uint8_t> full = UserPageBody();
    int accepted = 0;
    for (size_t cut = 0; cut < full.size(); ++cut) {
        silkroad::smc::sr_user_data::PageDataResult r;
        std::string why;
        if (silkroad::smc::sr_user_data::ParsePageData(
                Pkt(0x8002, std::vector<uint8_t>(full.begin(), full.begin() + static_cast<long>(cut))), r,
                why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0, "sr_user_data page1 truncated bodies accepted");
}

// A [u16 len] past the end of the body is a truncation, not a clamp.
void test_sr_user_data_parse_page1_string_past_end_fails() {
    std::vector<uint8_t> body = {1, 1, 0, 0x7f, 0x00, 'a', 'b'};   // name length 0x7f, two bytes present
    silkroad::smc::sr_user_data::PageDataResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_user_data::ParsePageData(Pkt(0x8002, body), r, why),
                   "sr_user_data page1 string past end");
    check::is_true(!why.empty(), "sr_user_data page1 string past end reason");
}

void test_sr_user_data_parse_page1_trailing_bytes_accepted() {
    std::vector<uint8_t> body = UserPageBody();
    body.push_back(0xff);
    body.push_back(0xee);
    silkroad::smc::sr_user_data::PageDataResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParsePageData(Pkt(0x8002, body), r, why),
                   "sr_user_data page1 trailing bytes");
    check::eq(r.user.ref_code, "Hero", "sr_user_data page1 trailing bytes ref_code");
}

// result 2 -> one error byte and every page cleared.
void test_sr_user_data_parse_page_failure() {
    silkroad::smc::sr_user_data::PageDataResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParsePageData(Pkt(0x8002, {2, 7}), r, why),
                   "sr_user_data failure parse");
    check::is_true(r.failed, "sr_user_data failure flag");
    check::eq_u(r.error_code, 7, "sr_user_data failure code");
    silkroad::smc::sr_user_data::PageDataResult cut;
    check::is_true(!silkroad::smc::sr_user_data::ParsePageData(Pkt(0x8002, {2}), cut, why),
                   "sr_user_data failure needs its error byte");
}

// Every other page keeps its payload raw (CAPTURE_GATED).
void test_sr_user_data_parse_other_page_raw() {
    silkroad::smc::sr_user_data::PageDataResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParsePageData(Pkt(0x8002, {1, 2, 0xde, 0xad}), r, why),
                   "sr_user_data page 2 parse");
    check::eq_u(r.page, 2, "sr_user_data page 2 number");
    check::is_true(!r.has_user_page, "sr_user_data page 2 not decoded");
    check::is_true(r.payload == std::vector<uint8_t>({0xde, 0xad}), "sr_user_data page 2 payload");
    silkroad::smc::sr_user_data::PageDataResult empty;
    check::is_true(silkroad::smc::sr_user_data::ParsePageData(Pkt(0x8002, {1, 2}), empty, why),
                   "sr_user_data page 2 without payload");
}

// ---- 0x8008 (FUN_10001ce0 + FUN_1001cd40) ---------------------------------------

std::vector<uint8_t> NickBody(int entries, bool truncate_last) {
    std::vector<uint8_t> b = {1, 1};
    PushU16(b, 0x1234);
    for (int i = 0; i < entries; ++i) {
        b.push_back(1);
        std::vector<uint8_t> rec(192, 0);
        rec[0] = 'N';
        rec[1] = 'a';
        rec[128] = 'n';
        rec[129] = 'i';
        if (truncate_last && i == entries - 1) rec.resize(100);
        b.insert(b.end(), rec.begin(), rec.end());
    }
    b.push_back(0);
    return b;
}

void test_sr_user_data_parse_nick_golden() {
    silkroad::smc::sr_user_data::NickPageResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParseNickPage(Pkt(0x8008, NickBody(2, false)), r, why),
                   "sr_user_data nick parse");
    check::eq_u(r.result, 1, "sr_user_data nick result");
    check::eq_u(r.flag, 1, "sr_user_data nick flag");
    check::eq_u(r.shard, 0x1234, "sr_user_data nick shard");
    check::eq_u(static_cast<unsigned>(r.entries.size()), 2, "sr_user_data nick entries");
    check::eq(r.entries[0].name, "Na", "sr_user_data nick name");
    check::eq(r.entries[0].nick, "ni", "sr_user_data nick nick");
}

void test_sr_user_data_parse_nick_truncated_record_fails() {
    silkroad::smc::sr_user_data::NickPageResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_user_data::ParseNickPage(Pkt(0x8008, NickBody(1, true)), r, why),
                   "sr_user_data nick truncated record");
    check::is_true(!silkroad::smc::sr_user_data::ParseNickPage(Pkt(0x8008, {}), r, why),
                   "sr_user_data nick empty body");
}

void test_sr_user_data_parse_nick_failure() {
    silkroad::smc::sr_user_data::NickPageResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParseNickPage(Pkt(0x8008, {2, 5}), r, why),
                   "sr_user_data nick failure parse");
    check::is_true(r.failed, "sr_user_data nick failure flag");
    check::eq_u(r.error_code, 5, "sr_user_data nick failure code");
}

// ---- 0x800c (FUN_10001c10 + FUN_1001c140) ---------------------------------------

void test_sr_user_data_parse_item_golden() {
    std::vector<uint8_t> b = {1, 4, 5, 1};
    for (int i = 0; i < 23; ++i) b.push_back(static_cast<uint8_t>(i));
    b.push_back(0);
    silkroad::smc::sr_user_data::ItemPageResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParseItemPage(Pkt(0x800c, b), r, why), "sr_user_data item parse");
    check::eq_u(r.first, 4, "sr_user_data item first");
    check::eq_u(r.second, 5, "sr_user_data item second");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1, "sr_user_data item records");
    check::eq_u(static_cast<unsigned>(r.records[0].size()), 23, "sr_user_data item record size");
    check::eq_u(static_cast<unsigned>(r.records[0][22]), 22, "sr_user_data item record tail");
}

void test_sr_user_data_parse_item_truncated_record_fails() {
    std::vector<uint8_t> b = {1, 4, 5, 1};
    for (int i = 0; i < 22; ++i) b.push_back(static_cast<uint8_t>(i));
    silkroad::smc::sr_user_data::ItemPageResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_user_data::ParseItemPage(Pkt(0x800c, b), r, why),
                   "sr_user_data item truncated record");
    check::is_true(!silkroad::smc::sr_user_data::ParseItemPage(Pkt(0x800c, {1, 4}), r, why),
                   "sr_user_data item truncated header");
}

// ---- 0x8010 (FUN_10001b30 + FUN_10019110) ---------------------------------------

std::vector<uint8_t> UnionBody() {
    std::vector<uint8_t> b = {1, 1};
    PushStr(b, "Alliance");
    PushU16(b, 3);
    PushU64(b, 0x1122334455667788ull);
    PushU32(b, 2);
    PushStr(b, "Leader");
    b.push_back(1);
    PushStr(b, "Helper");
    b.push_back(4);
    PushU32(b, 1);
    PushU32(b, 0xaabbccdd);
    b.push_back(5);          // siege flags
    PushU32(b, 2);           // entry count
    b.push_back(1);
    PushStr(b, "Fort");
    b.push_back(0);
    PushStr(b, "");
    return b;
}

void test_sr_user_data_parse_union_golden() {
    silkroad::smc::sr_user_data::UnionPageResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParseUnionPage(Pkt(0x8010, UnionBody()), r, why),
                   "sr_user_data union parse");
    check::is_true(r.has_union, "sr_user_data union decoded");
    check::eq(r.union_name, "Alliance", "sr_user_data union name");
    check::eq_u(r.field, 3, "sr_user_data union field");
    check::is_true(r.value == 0x1122334455667788ull, "sr_user_data union value");
    check::eq_u(r.member_count, 2, "sr_user_data union member count");
    check::eq(r.members[0].name, "Leader", "sr_user_data union member 1 name");
    check::eq_u(r.members[0].rank, 1, "sr_user_data union member 1 rank");
    check::eq(std::string(silkroad::smc::sr_user_data::UnionRankName(r.members[1].rank)), "Officer",
              "sr_user_data union rank name");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1, "sr_user_data union records");
    check::eq_u(r.records[0], 0xaabbccddu, "sr_user_data union record value");
    check::eq_u(r.siege_flags, 5, "sr_user_data union siege flags");
    check::eq_u(static_cast<unsigned>(r.siege_entries.size()), 2, "sr_user_data union siege entries");
    check::eq(r.siege_entries[0].second, "Fort", "sr_user_data union siege entry text");
    // retail ignores trailing bytes after the last entry
    std::vector<uint8_t> more = UnionBody();
    more.push_back(0x99);
    check::is_true(silkroad::smc::sr_user_data::ParseUnionPage(Pkt(0x8010, more), r, why),
                   "sr_user_data union trailing bytes accepted");
}

// A length that runs past the body is a truncation.
void test_sr_user_data_parse_union_string_past_end_fails() {
    std::vector<uint8_t> b = {1, 1, 0x40, 0x00, 'A'};
    silkroad::smc::sr_user_data::UnionPageResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_user_data::ParseUnionPage(Pkt(0x8010, b), r, why),
                   "sr_user_data union string past end");
}

void test_sr_user_data_parse_union_truncation_fails() {
    const std::vector<uint8_t> full = UnionBody();
    int accepted = 0;
    for (size_t cut = 2; cut < full.size(); ++cut) {   // cut 0/1 = result+flag, a valid short page
        silkroad::smc::sr_user_data::UnionPageResult r;
        std::string why;
        if (silkroad::smc::sr_user_data::ParseUnionPage(
                Pkt(0x8010, std::vector<uint8_t>(full.begin(), full.begin() + static_cast<long>(cut))), r,
                why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0, "sr_user_data union truncated bodies accepted");
}

// flag != 1: retail runs no parser at all.
void test_sr_user_data_parse_union_without_flag() {
    silkroad::smc::sr_user_data::UnionPageResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParseUnionPage(Pkt(0x8010, {1, 0}), r, why),
                   "sr_user_data union flag 0");
    check::is_true(!r.has_union, "sr_user_data union flag 0 not decoded");
}

// ---- shared ------------------------------------------------------------------------------------

void test_sr_user_data_parse_wrong_opcode() {
    silkroad::smc::sr_user_data::PageDataResult page;
    silkroad::smc::sr_user_data::NickPageResult nick;
    silkroad::smc::sr_user_data::ItemPageResult item;
    silkroad::smc::sr_user_data::UnionPageResult uni;
    std::string why;
    check::is_true(!silkroad::smc::sr_user_data::ParsePageData(Pkt(0x8008, UserPageBody()), page, why),
                   "sr_user_data page wrong opcode");
    check::is_true(!silkroad::smc::sr_user_data::ParseNickPage(Pkt(0x8002, NickBody(1, false)), nick, why),
                   "sr_user_data nick wrong opcode");
    check::is_true(!silkroad::smc::sr_user_data::ParseItemPage(Pkt(0x8008, {1, 0, 0, 0}), item, why),
                   "sr_user_data item wrong opcode");
    check::is_true(!silkroad::smc::sr_user_data::ParseUnionPage(Pkt(0x8002, UnionBody()), uni, why),
                   "sr_user_data union wrong opcode");
}

// console-session.md c3: {u8 02, u16 target, u16 inner opcode}.
void test_sr_user_data_parse_relay_failure() {
    silkroad::smc::sr_user_data::RelayError f;
    std::string why;
    check::is_true(silkroad::smc::sr_user_data::ParseRelayError(Pkt(0xb203, {2, 0x34, 0x12, 0x07, 0x40}), f, why),
                   "sr_user_data relay failure parse");
    check::eq_u(f.body_id, 0x1234, "sr_user_data relay failure body");
    check::eq_u(f.opcode, 0x4007, "sr_user_data relay failure opcode");
    check::is_true(!silkroad::smc::sr_user_data::ParseRelayError(Pkt(0xb203, {2, 0x34}), f, why),
                   "sr_user_data relay failure truncated");
    check::is_true(!silkroad::smc::sr_user_data::ParseRelayError(Pkt(0xb203, {1, 0, 0, 0, 0}), f, why),
                   "sr_user_data relay failure not a failure");
}

}  // namespace

// The verbs that take an inner opcode may relay only the opcodes the plugin knows, and they need --yes:
// "refresh <body> 0x7xxx" must not become a send-any-opcode door.
struct RecordingTransport : silkroad::net::ByteTransport {
    size_t sent_bytes = 0;
    bool SendAll(const uint8_t *, int n) override { sent_bytes += static_cast<size_t>(n); return true; }
    bool RecvAll(uint8_t *, int) override { return false; }
    bool WaitReadable(int) override { return true; }
    void Close() override {}
};

int RunUserDataCli(const std::vector<std::string> &tail, size_t &sent_bytes, std::string &text) {
    silkroad::smc::sr_user_data::RegisterSrUserDataVerbs();
    RecordingTransport transport;
    silkroad::smc::SetSessionOpener([&](const std::string &, unsigned, const std::string &, const std::string &,
                              std::ostream &, const std::function<int(silkroad::smc::Link &)> &body) {
        silkroad::smc::Link::Options options;
        options.security_handshake = false;
        silkroad::smc::Link link(transport, options);
        return body(link);
    });
#ifdef _WIN32
    _putenv_s("SMC_TEST_PASS", "pw");
#else
    setenv("SMC_TEST_PASS", "pw", 1);
#endif
    std::vector<std::string> words = {"smc", "--gm", "127.0.0.1:1", "--user", "op", "--pass-env",
                                      "SMC_TEST_PASS"};
    words.insert(words.end(), tail.begin(), tail.end());
    std::vector<char *> argv;
    for (auto &w : words) argv.push_back(w.data());
    std::ostringstream out;
    const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
    silkroad::smc::SetSessionOpener(nullptr);
    sent_bytes = transport.sent_bytes;
    text = out.str();
    return rc;
}

void test_sr_user_data_opcode_gate() {
    size_t sent = 0;
    std::string text;
    // An opcode outside the known list is refused even with --yes, and nothing reaches the wire.
    check::eq_u(static_cast<unsigned>(RunUserDataCli({"sr-user-data", "refresh", "1", "0x7203", "1", "2", "--yes"}, sent, text)), 2,
                "sr_user_data refresh unknown opcode exit");
    check::eq_u(static_cast<unsigned>(sent), 0, "sr_user_data refresh unknown opcode sends nothing");
    check::eq_u(static_cast<unsigned>(RunUserDataCli({"sr-user-data", "char", "1", "0x7005", "0", "bob", "--yes"}, sent, text)), 2,
                "sr_user_data char unknown opcode exit");
    check::eq_u(static_cast<unsigned>(sent), 0, "sr_user_data char unknown opcode sends nothing");
    // The opcode-taking verbs are writes: without --yes nothing is sent, whatever the opcode.
    check::eq_u(static_cast<unsigned>(RunUserDataCli({"sr-user-data", "refresh", "1", "0x4001", "1", "2"}, sent, text)), 2,
                "sr_user_data refresh needs --yes");
    check::eq_u(static_cast<unsigned>(sent), 0, "sr_user_data refresh without --yes sends nothing");
    // A known opcode with --yes goes through (the dead-answer wait then fails with 1).
    check::is_true(RunUserDataCli({"sr-user-data", "refresh", "1", "0x4001", "1", "2", "--yes"}, sent, text) != 2 && sent > 0,
                   "sr_user_data refresh known opcode with --yes is relayed");
}

int run_smc_sr_user_data_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_sr_user_data_build_history_golden(); done("test_sr_user_data_build_history_golden");
    test_sr_user_data_build_detail_golden(); done("test_sr_user_data_build_detail_golden");
    test_sr_user_data_build_nick_golden(); done("test_sr_user_data_build_nick_golden");
    test_sr_user_data_build_name_search_golden(); done("test_sr_user_data_build_name_search_golden");
    test_sr_user_data_build_item_search_golden(); done("test_sr_user_data_build_item_search_golden");
    test_sr_user_data_build_char_item_golden(); done("test_sr_user_data_build_char_item_golden");
    test_sr_user_data_build_siege_golden(); done("test_sr_user_data_build_siege_golden");
    test_sr_user_data_build_refresh_golden(); done("test_sr_user_data_build_refresh_golden");
    test_sr_user_data_build_rejects_oversize(); done("test_sr_user_data_build_rejects_oversize");
    test_sr_user_data_parse_page1_golden(); done("test_sr_user_data_parse_page1_golden");
    test_sr_user_data_parse_page1_every_truncation_fails();
    done("test_sr_user_data_parse_page1_every_truncation_fails");
    test_sr_user_data_parse_page1_string_past_end_fails();
    done("test_sr_user_data_parse_page1_string_past_end_fails");
    test_sr_user_data_parse_page1_trailing_bytes_accepted();
    done("test_sr_user_data_parse_page1_trailing_bytes_accepted");
    test_sr_user_data_parse_page_failure(); done("test_sr_user_data_parse_page_failure");
    test_sr_user_data_parse_other_page_raw(); done("test_sr_user_data_parse_other_page_raw");
    test_sr_user_data_parse_nick_golden(); done("test_sr_user_data_parse_nick_golden");
    test_sr_user_data_parse_nick_truncated_record_fails();
    done("test_sr_user_data_parse_nick_truncated_record_fails");
    test_sr_user_data_parse_nick_failure(); done("test_sr_user_data_parse_nick_failure");
    test_sr_user_data_parse_item_golden(); done("test_sr_user_data_parse_item_golden");
    test_sr_user_data_parse_item_truncated_record_fails();
    done("test_sr_user_data_parse_item_truncated_record_fails");
    test_sr_user_data_parse_union_golden(); done("test_sr_user_data_parse_union_golden");
    test_sr_user_data_parse_union_string_past_end_fails();
    done("test_sr_user_data_parse_union_string_past_end_fails");
    test_sr_user_data_parse_union_truncation_fails();
    done("test_sr_user_data_parse_union_truncation_fails");
    test_sr_user_data_parse_union_without_flag(); done("test_sr_user_data_parse_union_without_flag");
    test_sr_user_data_parse_wrong_opcode(); done("test_sr_user_data_parse_wrong_opcode");
    test_sr_user_data_parse_relay_failure(); done("test_sr_user_data_parse_relay_failure");
    test_sr_user_data_opcode_gate(); done("test_sr_user_data_opcode_gate");
    return 0;
}
