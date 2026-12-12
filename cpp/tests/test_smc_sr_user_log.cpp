// SR_UserLog plugin codec: golden bytes for every builder, layout-built answers,
// truncation and string-edge cases for every parser (docs/plugins/SR_UserLog.md; the export
// lines are cited in the codec).
#include "check.h"
#include "silkroad/smc/plugins/sr_user_log.h"

#include <cstdint>
#include <string>
#include <vector>

namespace {

void PushU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PushU32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v >> 16));
    b.push_back(static_cast<uint8_t>(v >> 24));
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

bool Same(const std::vector<uint8_t> &a, const std::vector<uint8_t> &b) { return a == b; }

// ---- builders -----------------------------------------------------------------------------------

// SR_UserLog.dll -- three strings, nothing else.
void test_sr_user_log_build_cash_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_log::BuildCashLogQuery("ab", "c", "");
    const std::vector<uint8_t> want = {0x02, 0x00, 'a', 'b', 0x01, 0x00, 'c', 0x00, 0x00};
    check::eq_u(p.opcode, 0x400b, "sr_user_log cash opcode");
    check::is_true(Same(p.body, want), "sr_user_log cash body");
}

// SR_UserLog.dll -- [u8 a][u8 b] then four strings.
void test_sr_user_log_build_game_golden() {
    silkroad::smc::sr_user_log::GameLogQuery q;
    q.selector_a = 1;
    q.selector_b = 2;
    q.text1 = "x";
    q.text2 = "y";
    q.text3 = "z";
    q.text4 = "w";
    const silkroad::net::Packet p = silkroad::smc::sr_user_log::BuildGameLogQuery(q);
    const std::vector<uint8_t> want = {0x01, 0x02, 0x01, 0x00, 'x', 0x01, 0x00, 'y',
                                       0x01, 0x00, 'z', 0x01, 0x00, 'w'};
    check::eq_u(p.opcode, 0x4001, "sr_user_log game opcode");
    check::is_true(Same(p.body, want), "sr_user_log game body");
}

// SR_UserLog.dll -- has_marker (the site) appends the u32 marker 0x00000032 (ShardManager reads four bytes for type 4).
void test_sr_user_log_build_game_type4_marker() {
    silkroad::smc::sr_user_log::GameLogQuery q;
    q.selector_a = 4;
    q.selector_b = 0;
    q.has_marker = true;
    const silkroad::net::Packet p = silkroad::smc::sr_user_log::BuildGameLogQuery(q);
    const std::vector<uint8_t> want = {0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x32, 0x00, 0x00, 0x00};
    check::is_true(Same(p.body, want), "sr_user_log game type-4 marker");
}

// SR_UserLog.dll (sets 0x1e) -- the record limit follows the four strings.
void test_sr_user_log_build_game_limit() {
    silkroad::smc::sr_user_log::GameLogQuery q;
    q.selector_a = 2;
    q.selector_b = 3;
    q.text1 = "a";
    q.has_limit = true;
    q.limit = 30;
    const silkroad::net::Packet p = silkroad::smc::sr_user_log::BuildGameLogQuery(q);
    const std::vector<uint8_t> want = {0x02, 0x03, 0x01, 0x00, 'a', 0x00, 0x00, 0x00,
                                       0x00, 0x00, 0x00, 0x1e, 0x00, 0x00, 0x00};
    check::is_true(Same(p.body, want), "sr_user_log game limit");
}

// SR_ShardManager sub_47b390 reader: u32, u32, u8 then two strings.
void test_sr_user_log_build_event_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_log::BuildServerEventLogQuery(0x01020304u, 2, 3, "a", "b");
    const std::vector<uint8_t> want = {0x04, 0x03, 0x02, 0x01, 0x02, 0x00, 0x00, 0x00, 0x03,
                                       0x01, 0x00, 'a', 0x01, 0x00, 'b'};
    check::eq_u(p.opcode, 0x4018, "sr_user_log event opcode");
    check::is_true(Same(p.body, want), "sr_user_log event body");
}

// SR_UserLog.dll -- u32, u8, two strings.
void test_sr_user_log_build_siege_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_log::BuildSiegeLogQuery(0x01021234u, 5, "s", "");
    const std::vector<uint8_t> want = {0x34, 0x12, 0x02, 0x01, 0x05, 0x01, 0x00, 's', 0x00, 0x00};
    check::eq_u(p.opcode, 0x400e, "sr_user_log siege opcode");
    check::is_true(Same(p.body, want), "sr_user_log siege body");
}

// GlobalManager sub_448030 reader -- direct 0x7404: string, u8 category, string, string.
void test_sr_user_log_build_smlog_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_log::BuildSmLogQuery("u", 0x44, "c", "d");
    const std::vector<uint8_t> want = {0x01, 0x00, 'u', 0x44,
                                       0x01, 0x00, 'c', 0x01, 0x00, 'd'};
    check::eq_u(p.opcode, 0x7404, "sr_user_log smlog opcode");
    check::is_true(Same(p.body, want), "sr_user_log smlog body");
}

// ---- 0x800b cash log ----------------------------------------------------------------------------

std::vector<uint8_t> CashRecord() {
    std::vector<uint8_t> rec(0xa0, 0xee);
    rec[0] = 0xea;   // 2026
    rec[1] = 0x07;
    rec[2] = 0x01;   // 1
    rec[3] = 0x00;
    rec[4] = 0x02;   // 2
    rec[5] = 0x00;
    rec[6] = 0x03;   // 3
    rec[7] = 0x00;
    rec[8] = 0x04;   // 4
    rec[9] = 0x00;
    return rec;
}

void test_sr_user_log_parse_cash_golden() {
    std::vector<uint8_t> body = {0x01, 0x01};   // result 1, continuation flag 1
    const std::vector<uint8_t> rec = CashRecord();
    body.insert(body.end(), rec.begin(), rec.end());
    body.push_back(0x00);   // page ends
    silkroad::smc::sr_user_log::CashLogResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_log::ParseCashLog(Pkt(0x800b, body), r, why), "sr_user_log cash parse");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1u, "sr_user_log cash record count");
    if (r.records.size() == 1) {
        check::eq_u(r.records[0].date[0], 2026, "sr_user_log cash year");
        check::eq_u(r.records[0].date[1], 1, "sr_user_log cash month");
        check::eq_u(r.records[0].date[2], 2, "sr_user_log cash day");
        check::eq_u(r.records[0].date[3], 3, "sr_user_log cash hour");
        check::eq_u(r.records[0].date[4], 4, "sr_user_log cash minute");
        check::eq_u(static_cast<unsigned>(r.records[0].raw.size()), 0xa0u, "sr_user_log cash record size");
    }
    // The result-2 page is one byte and ends the read.
    silkroad::smc::sr_user_log::CashLogResult failed;
    check::is_true(silkroad::smc::sr_user_log::ParseCashLog(Pkt(0x800b, {0x02}), failed, why) && failed.records.empty(),
                   "sr_user_log cash failed page");
}

void test_sr_user_log_parse_cash_truncated() {
    std::vector<uint8_t> body = {0x01, 0x01};
    const std::vector<uint8_t> rec = CashRecord();
    body.insert(body.end(), rec.begin(), rec.end());
    silkroad::smc::sr_user_log::CashLogResult r;
    std::string why;
    int accepted = 0;
    for (size_t cut = 0; cut < body.size(); ++cut) {
        if (silkroad::smc::sr_user_log::ParseCashLog(Pkt(0x800b, std::vector<uint8_t>(body.begin(), body.begin() + cut)), r,
                                           why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0u, "sr_user_log cash truncated accepted");
    check::is_true(!silkroad::smc::sr_user_log::ParseCashLog(Pkt(0x8001, {0x00}), r, why),
                   "sr_user_log cash wrong opcode");
}

// ---- 0x8001 game log ----------------------------------------------------------------------------

std::vector<uint8_t> GameHead(uint8_t type) {
    const size_t n = (type == 1 || type == 3) ? 25 : 36;
    std::vector<uint8_t> head(n);
    for (size_t i = 0; i < n; ++i) head[i] = static_cast<uint8_t>(i + 1);
    return head;
}

std::vector<uint8_t> GameRecord(uint8_t type, const std::string &t1, const std::string &t2) {
    std::vector<uint8_t> b = GameHead(type);
    PushStr(b, t1);
    PushStr(b, t2);
    if (type == 2 || type == 4) {
        for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>(0xc0 + i));
    }
    return b;
}

std::vector<uint8_t> GamePage(uint8_t type, uint16_t count, const std::string &tail) {
    std::vector<uint8_t> body = {0x01, type, 0x07};   // result, page type, dead byte
    PushU16(body, count);
    for (uint16_t i = 0; i < count; ++i) {
        const std::vector<uint8_t> rec = GameRecord(type, "aa", "bb");
        body.insert(body.end(), rec.begin(), rec.end());
    }
    if (count != 0) PushStr(body, tail);
    return body;
}

void test_sr_user_log_parse_game_golden() {
    silkroad::smc::sr_user_log::GameLogResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x8001, GamePage(1, 1, "done")), r, why),
                   "sr_user_log game parse");
    check::eq_u(r.unused, 7, "sr_user_log game dead header byte");
    check::eq_u(r.type, 1, "sr_user_log game type");
    check::eq_u(r.count, 1, "sr_user_log game count");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1u, "sr_user_log game records");
    if (r.records.size() == 1) {
        check::eq_u(static_cast<unsigned>(r.records[0].head.size()), 25u, "sr_user_log game head size");
        check::eq(r.records[0].text1, "aa", "sr_user_log game text1");
        check::eq(r.records[0].text2, "bb", "sr_user_log game text2");
        check::is_true(r.records[0].tail.empty(), "sr_user_log game type-1 no tail");
    }
    check::is_true(r.has_tail, "sr_user_log game page tail");
    check::eq(r.tail, "done", "sr_user_log game page tail text");
}

void test_sr_user_log_parse_game_type2() {
    silkroad::smc::sr_user_log::GameLogResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x8001, GamePage(2, 2, "t")), r, why),
                   "sr_user_log game type 2 parse");
    check::eq_u(static_cast<unsigned>(r.records.size()), 2u, "sr_user_log game type 2 records");
    if (r.records.size() == 2) {
        check::eq_u(static_cast<unsigned>(r.records[1].head.size()), 36u, "sr_user_log game type 2 head size");
        check::eq_u(static_cast<unsigned>(r.records[1].tail.size()), 8u, "sr_user_log game type 2 tail size");
    }
    // Type 4 reads the same 44-byte record as type 2.
    silkroad::smc::sr_user_log::GameLogResult four;
    check::is_true(silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x8001, GamePage(4, 1, "")), four, why),
                   "sr_user_log game type 4 parse");
    if (!four.records.empty()) check::eq_u(static_cast<unsigned>(four.records[0].tail.size()), 8u,
                                           "sr_user_log game type 4 tail size");
    // The failure page reads one error byte.
    silkroad::smc::sr_user_log::GameLogResult fail;
    check::is_true(silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x8001, {0x02, 0x09}), fail, why) && fail.extra == 9,
                   "sr_user_log game failed page");
}

void test_sr_user_log_parse_game_truncated() {
    const std::vector<uint8_t> full = GamePage(2, 1, "t");
    silkroad::smc::sr_user_log::GameLogResult r;
    std::string why;
    int accepted = 0;
    for (size_t cut = 0; cut + 1 < full.size(); ++cut) {
        if (silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x8001, std::vector<uint8_t>(full.begin(), full.begin() + cut)), r,
                                           why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0u, "sr_user_log game truncated accepted");
    check::is_true(!silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x8001, {0x02}), r, why),
                   "sr_user_log game failure without error byte");
    check::is_true(!silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x800b, GamePage(1, 0, "")), r, why),
                   "sr_user_log game wrong opcode");
}

void test_sr_user_log_parse_game_string_edge() {
    std::vector<uint8_t> body = {0x01, 0x01, 0x07};
    PushU16(body, 1);
    const std::vector<uint8_t> head = GameHead(1);
    body.insert(body.end(), head.begin(), head.end());
    PushU16(body, 5);   // length past the end
    body.push_back('a');
    silkroad::smc::sr_user_log::GameLogResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x8001, body), r, why),
                   "sr_user_log game string past end");
    // An empty page needs no trailing string.
    check::is_true(silkroad::smc::sr_user_log::ParseGameLog(Pkt(0x8001, GamePage(1, 0, "")), r, why) && r.records.empty() &&
                       !r.has_tail,
                   "sr_user_log game empty page");
}

// ---- 0x8018 server-event log --------------------------------------------------------------------

std::vector<uint8_t> EventRecord() {
    std::vector<uint8_t> b;
    PushU32(b, 0x11);
    for (int i = 0; i < 16; ++i) b.push_back(static_cast<uint8_t>(i));
    PushU32(b, 3);   // ServerEventID
    b.push_back(4);  // LogType
    PushStr(b, "hi");
    return b;
}

void test_sr_user_log_parse_event_golden() {
    std::vector<uint8_t> body = {0x01, 0x00, 0x02};
    const std::vector<uint8_t> rec = EventRecord();
    body.insert(body.end(), rec.begin(), rec.end());
    body.insert(body.end(), rec.begin(), rec.end());
    PushStr(body, "tail");
    silkroad::smc::sr_user_log::ServerEventLogResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_log::ParseServerEventLog(Pkt(0x8018, body), r, why), "sr_user_log event parse");
    check::eq_u(static_cast<unsigned>(r.count), 2u, "sr_user_log event count");
    check::eq_u(static_cast<unsigned>(r.records.size()), 2u, "sr_user_log event records");
    if (r.records.size() == 2) {
        check::eq_u(r.records[0].id, 0x11u, "sr_user_log event id");
        check::eq_u(static_cast<unsigned>(r.records[0].data.size()), 16u, "sr_user_log event data size");
        check::eq_u(r.records[0].server_event_id, 3, "sr_user_log event server event id");
        check::eq_u(r.records[0].log_type, 4, "sr_user_log event log type");
        check::eq(r.records[0].text, "hi", "sr_user_log event text");
    }
    check::is_true(r.has_tail, "sr_user_log event tail flag");
    check::eq(r.tail, "tail", "sr_user_log event tail text");
    silkroad::smc::sr_user_log::ServerEventLogResult failed;
    check::is_true(silkroad::smc::sr_user_log::ParseServerEventLog(Pkt(0x8018, {0x02}), failed, why),
                   "sr_user_log event failed page");
}

void test_sr_user_log_parse_event_truncated() {
    std::vector<uint8_t> body = {0x01, 0x00, 0x01};
    const std::vector<uint8_t> rec = EventRecord();
    body.insert(body.end(), rec.begin(), rec.end());
    PushStr(body, "tail");
    silkroad::smc::sr_user_log::ServerEventLogResult r;
    std::string why;
    int accepted = 0;
    for (size_t cut = 0; cut + 1 < body.size(); ++cut) {
        if (silkroad::smc::sr_user_log::ParseServerEventLog(
                Pkt(0x8018, std::vector<uint8_t>(body.begin(), body.begin() + cut)), r, why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0u, "sr_user_log event truncated accepted");
    check::is_true(!silkroad::smc::sr_user_log::ParseServerEventLog(Pkt(0x8001, body), r, why),
                   "sr_user_log event wrong opcode");
}

// ---- 0x800e siege log ---------------------------------------------------------------------------

std::vector<uint8_t> SiegeRecord(uint8_t event) {
    std::vector<uint8_t> b;
    PushU32(b, 0x99);
    for (int i = 0; i < 16; ++i) b.push_back(static_cast<uint8_t>(0x40 + i));
    b.push_back(event);
    PushU32(b, 1);
    PushU32(b, 2);
    PushU32(b, 3);
    PushStr(b, "guild");
    return b;
}

void test_sr_user_log_parse_siege_golden() {
    std::vector<uint8_t> body = {0x01, 0x05};
    PushU16(body, 2);
    const std::vector<uint8_t> rec = SiegeRecord(9);
    body.insert(body.end(), rec.begin(), rec.end());
    body.insert(body.end(), rec.begin(), rec.end());
    PushStr(body, "note");
    silkroad::smc::sr_user_log::SiegeLogResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_log::ParseSiegeLog(Pkt(0x800e, body), r, why), "sr_user_log siege parse");
    check::eq_u(static_cast<unsigned>(r.count), 2u, "sr_user_log siege count");
    check::eq_u(static_cast<unsigned>(r.extra), 5u, "sr_user_log siege header byte");
    if (r.records.size() == 2) {
        check::eq_u(r.records[0].fortress_id, 0x99u, "sr_user_log siege id");
        check::eq_u(static_cast<unsigned>(r.records[0].event), 9u, "sr_user_log siege event");
        check::eq_u(r.records[0].char_id, 1u, "sr_user_log siege a");
        check::eq_u(r.records[0].data1, 2u, "sr_user_log siege b");
        check::eq_u(r.records[0].data2, 3u, "sr_user_log siege c");
        check::eq(r.records[0].text, "guild", "sr_user_log siege text");
    }
    check::is_true(r.has_tail && r.tail == "note", "sr_user_log siege tail");
    silkroad::smc::sr_user_log::SiegeLogResult failed;
    check::is_true(silkroad::smc::sr_user_log::ParseSiegeLog(Pkt(0x800e, {0x02}), failed, why),
                   "sr_user_log siege failed page");
}

void test_sr_user_log_parse_siege_truncated() {
    std::vector<uint8_t> body = {0x01, 0x00};
    PushU16(body, 1);
    const std::vector<uint8_t> rec = SiegeRecord(1);
    body.insert(body.end(), rec.begin(), rec.end());
    PushStr(body, "note");
    silkroad::smc::sr_user_log::SiegeLogResult r;
    std::string why;
    int accepted = 0;
    for (size_t cut = 0; cut + 1 < body.size(); ++cut) {
        if (silkroad::smc::sr_user_log::ParseSiegeLog(Pkt(0x800e, std::vector<uint8_t>(body.begin(), body.begin() + cut)), r,
                                            why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0u, "sr_user_log siege truncated accepted");
    check::is_true(!silkroad::smc::sr_user_log::ParseSiegeLog(Pkt(0x8018, body), r, why), "sr_user_log siege wrong opcode");
}

// ---- game-log record fields (live, retail ShardManager 2026-12-12) ----------------------------------

std::vector<uint8_t> Bytes(std::initializer_list<int> v) {
    std::vector<uint8_t> out;
    for (int x : v) out.push_back(static_cast<uint8_t>(x));
    return out;
}

// A type-1 record as the retail ShardManager sent it: 2026-10-27 11:37:45.377, EventID 1, Data1 3, Data2 2030151872.
void test_sr_user_log_decode_char_event_live() {
    silkroad::smc::sr_user_log::GameLogRecord rec;
    rec.type = 1;
    rec.head = Bytes({0xea, 0x07, 0x0a, 0x00, 0x1b, 0x00, 0x0b, 0x00, 0x25, 0x00, 0x2d, 0x00, 0x40, 0x90, 0x78, 0x16,
                      0x01, 0x03, 0x00, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x79});
    silkroad::smc::sr_user_log::CharEventFields f;
    check::is_true(silkroad::smc::sr_user_log::DecodeCharEvent(rec, f), "sr_user_log char event decodes");
    check::eq_u(f.time.year, 2026u, "char event year");
    check::eq_u(f.time.month, 10u, "char event month");
    check::eq_u(f.time.day, 27u, "char event day");
    check::eq_u(f.time.hour, 11u, "char event hour");
    check::eq_u(f.time.minute, 37u, "char event minute");
    check::eq_u(f.time.second, 45u, "char event second");
    check::eq_u(f.time.fraction_ns, 377000000u, "char event fraction");
    check::eq_u(f.event_id, 1u, "char event id");
    check::eq_u(f.data1, 3u, "char event data1");
    check::eq_u(f.data2, 2030151872u, "char event data2");
    rec.type = 2;
    check::is_true(!silkroad::smc::sr_user_log::DecodeCharEvent(rec, f), "char event refuses an item record type");
}

// A type-2 record: serial 72339069015688434, 2026-12-04 14:20:12.673, item 6331, dwData 1, op 30, slot 255 -> 20, gold 0.
void test_sr_user_log_decode_item_event_live() {
    silkroad::smc::sr_user_log::GameLogRecord rec;
    rec.type = 2;
    rec.head = Bytes({0xf2, 0x04, 0x10, 0x00, 0x00, 0x00, 0x01, 0x01, 0xea, 0x07, 0x0c, 0x00, 0x04, 0x00, 0x0e, 0x00,
                      0x14, 0x00, 0x0c, 0x00, 0x40, 0x2a, 0x1d, 0x28, 0xbb, 0x18, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                      0x00, 0x1e, 0xff, 0x14});
    rec.tail = Bytes({0, 0, 0, 0, 0, 0, 0, 0});
    silkroad::smc::sr_user_log::ItemEventFields f;
    check::is_true(silkroad::smc::sr_user_log::DecodeItemEvent(rec, f), "sr_user_log item event decodes");
    check::is_true(f.serial == 72339069015688434ull, "item event serial");
    check::eq_u(f.time.year, 2026u, "item event year");
    check::eq_u(f.time.month, 12u, "item event month");
    check::eq_u(f.time.second, 12u, "item event second");
    check::eq_u(f.time.fraction_ns, 673000000u, "item event fraction");
    check::eq_u(f.item_ref_id, 6331u, "item event ref id");
    check::eq_u(f.data, 1u, "item event data");
    check::eq_u(f.target_storage, 0u, "item event storage");
    check::eq_u(f.operation, 30u, "item event operation");
    check::eq_u(f.slot_from, 255u, "item event slot from");
    check::eq_u(f.slot_to, 20u, "item event slot to");
    check::is_true(f.gold == 0, "item event gold");
    rec.tail.clear();
    check::is_true(!silkroad::smc::sr_user_log::DecodeItemEvent(rec, f), "item event refuses a missing tail");
}

// ---- 0xb404 SM log ------------------------------------------------------------------------------

void test_sr_user_log_parse_smlog_golden() {
    std::vector<uint8_t> body = {0x01, 0x01};
    std::vector<uint8_t> rec(0x191, 0x00);
    rec[0] = 'a';
    rec[1] = 'd';
    rec[0x80] = 5;
    rec[0x81] = 'x';
    rec[0x181] = 0xea;   // 2026-12-12 02:42:45.077, as the retail GlobalManager sent it
    rec[0x182] = 0x07;
    rec[0x183] = 0x0c;
    body.insert(body.end(), rec.begin(), rec.end());
    body.push_back(0x00);
    silkroad::smc::sr_user_log::SmLogResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_log::ParseSmLog(Pkt(0xb404, body), r, why), "sr_user_log smlog parse");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1u, "sr_user_log smlog records");
    if (!r.records.empty()) {
        check::eq_u(static_cast<unsigned>(r.records[0].category), 5u, "sr_user_log smlog category");
        check::eq_u(static_cast<unsigned>(r.records[0].raw.size()), 0x191u, "sr_user_log smlog record size");
        check::is_true(r.records[0].user_id == "ad", "sr_user_log smlog user id");
        check::is_true(r.records[0].text == "x", "sr_user_log smlog text");
        check::eq_u(r.records[0].time.year, 2026u, "sr_user_log smlog year");
        check::eq_u(r.records[0].time.month, 12u, "sr_user_log smlog month");
    }
    silkroad::smc::sr_user_log::SmLogResult failed;
    check::is_true(silkroad::smc::sr_user_log::ParseSmLog(Pkt(0xb404, {0x02}), failed, why), "sr_user_log smlog failed page");
}

void test_sr_user_log_parse_smlog_truncated() {
    std::vector<uint8_t> body = {0x01, 0x01};
    std::vector<uint8_t> rec(0x191, 0x00);
    body.insert(body.end(), rec.begin(), rec.end());
    silkroad::smc::sr_user_log::SmLogResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_user_log::ParseSmLog(Pkt(0xb404, body), r, why),
                   "sr_user_log smlog truncated record");
    body.push_back(0x01);
    check::is_true(!silkroad::smc::sr_user_log::ParseSmLog(Pkt(0xb404, body), r, why),
                   "sr_user_log smlog truncated flag");
    check::is_true(!silkroad::smc::sr_user_log::ParseSmLog(Pkt(0xb400, body), r, why), "sr_user_log smlog wrong opcode");
}

// ---- 0xb203 relay failure -----------------------------------------------------------------------

void test_sr_user_log_parse_relay_failure() {
    silkroad::smc::sr_user_log::RelayError f;
    std::string why;
    check::is_true(silkroad::smc::sr_user_log::ParseRelayError(Pkt(0xb203, {0x02, 0x34, 0x12, 0x0b, 0x40}), f, why),
                   "sr_user_log relay failure parse");
    check::eq_u(f.body_id, 0x1234, "sr_user_log relay body id");
    check::eq_u(f.opcode, 0x400b, "sr_user_log relay opcode");
    check::is_true(!silkroad::smc::sr_user_log::ParseRelayError(Pkt(0xb203, {0x01, 0x34, 0x12, 0x0b, 0x40}), f, why),
                   "sr_user_log relay not a failure");
    check::is_true(!silkroad::smc::sr_user_log::ParseRelayError(Pkt(0xb203, {0x02, 0x34}), f, why),
                   "sr_user_log relay truncated");
}

}   // namespace

int run_smc_sr_user_log_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_sr_user_log_build_cash_golden(); done("test_sr_user_log_build_cash_golden");
    test_sr_user_log_build_game_golden(); done("test_sr_user_log_build_game_golden");
    test_sr_user_log_build_game_type4_marker(); done("test_sr_user_log_build_game_type4_marker");
    test_sr_user_log_build_game_limit(); done("test_sr_user_log_build_game_limit");
    test_sr_user_log_build_event_golden(); done("test_sr_user_log_build_event_golden");
    test_sr_user_log_build_siege_golden(); done("test_sr_user_log_build_siege_golden");
    test_sr_user_log_build_smlog_golden(); done("test_sr_user_log_build_smlog_golden");
    test_sr_user_log_decode_char_event_live(); done("test_sr_user_log_decode_char_event_live");
    test_sr_user_log_decode_item_event_live(); done("test_sr_user_log_decode_item_event_live");
    test_sr_user_log_parse_cash_golden(); done("test_sr_user_log_parse_cash_golden");
    test_sr_user_log_parse_cash_truncated(); done("test_sr_user_log_parse_cash_truncated");
    test_sr_user_log_parse_game_golden(); done("test_sr_user_log_parse_game_golden");
    test_sr_user_log_parse_game_type2(); done("test_sr_user_log_parse_game_type2");
    test_sr_user_log_parse_game_truncated(); done("test_sr_user_log_parse_game_truncated");
    test_sr_user_log_parse_game_string_edge(); done("test_sr_user_log_parse_game_string_edge");
    test_sr_user_log_parse_event_golden(); done("test_sr_user_log_parse_event_golden");
    test_sr_user_log_parse_event_truncated(); done("test_sr_user_log_parse_event_truncated");
    test_sr_user_log_parse_siege_golden(); done("test_sr_user_log_parse_siege_golden");
    test_sr_user_log_parse_siege_truncated(); done("test_sr_user_log_parse_siege_truncated");
    test_sr_user_log_parse_smlog_golden(); done("test_sr_user_log_parse_smlog_golden");
    test_sr_user_log_parse_smlog_truncated(); done("test_sr_user_log_parse_smlog_truncated");
    test_sr_user_log_parse_relay_failure(); done("test_sr_user_log_parse_relay_failure");
    return 0;
}
