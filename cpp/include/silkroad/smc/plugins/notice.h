#pragma once

// Notice.dll codec: the launcher-notice article editor (three writes, one list).
// Spec: docs/plugins/Notice.md. Export: Notice.dll.
//
// Every request goes straight to the GlobalManager over the console's own link (the plugin sends
// through DAT_1007dc90, e.g.), so the caller uses Link::Send, not SendToShard.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <vector>

namespace silkroad::smc::notice {

// 0x7207 add notice article: content id (ONE byte, fixed by the retail GlobalManager reader), subject, text.
silkroad::net::Packet BuildAddNotice(uint8_t content_id, const std::string &subject, const std::string &text);

// 0x7209 edit notice article: [u32 id][u16 len]subject[u16 len]text (Notice.dll 0x100020bb: the id is a 4-byte append).
// Limits of the console: subject at most 80 bytes, text at most 1024.
silkroad::net::Packet BuildEditNotice(uint32_t id, const std::string &subject, const std::string &text);

// 0x7208 delete notice article: [u32 id] (Notice.dll 0x10001d95).
silkroad::net::Packet BuildDeleteNotice(uint32_t id);

// 0x7206 list notice articles: [u8 content id]. Notice.dll sends it from its refresh (0x100013d3) and again after every
// successful write; the GlobalManager reads one byte and selects the articles of that content id.
silkroad::net::Packet BuildListNotices(uint8_t content_id = 0);

// One list row: id u32, content id u8, subject, text, then 16 bytes.
struct NoticeArticle {
    uint32_t id = 0;
    uint8_t flag = 0;      // the content id: the byte after the id is the second column of the `_Notice` table
    std::string subject;
    std::string text;
    // The 16 bytes read into node+0x40 are the "EditDate" column (the list's second column header
    // the second cell is formatted from them by FUN_1000c690). Unconfirmed: the byte layout
    // (a 16-byte SYSTEMTIME-like value is likely) is not shown, so they are kept raw.
    uint8_t edit_date[16] = {};
};

// 0xb206 notice article list: result u8 (2 = the query failed), then u8 more + rows;
// result 2 carries no rows.
struct NoticeListResult {
    uint8_t result = 0;
    std::vector<NoticeArticle> articles;
};

bool ParseNoticeList(const silkroad::net::Packet &pkt, NoticeListResult &out, std::string &why);

// 0xb207 / 0xb208 / 0xb209: the answers to add, delete and edit. Each body is one byte: 1 = success, anything else =
// failure (Notice.dll handlers at 0x10001730, 0x10001870, 0x10001950, each `cmp dl, 1`). An empty body is
// accepted by the parser (`has_result` false) and counts as a failure: retail would read past the end.
struct NoticeWriteResult {
    bool has_result = false;
    uint8_t result = 0;
    bool ok() const { return has_result && result == 1; }
};

// Add: expects 0xb207 (request 0x7207 + 0x4000).
bool ParseAddNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why);
// Edit (0x7209) answers with 0xb209 and delete (0x7208) with 0xb208. Both parsers accept either opcode; the verbs
// wait for either.
bool ParseEditNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why);
bool ParseDeleteNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why);


// Opcodes the codec and the verbs both use (one copy, shared here).
constexpr uint16_t kOpNoticeList = 0xb206;
constexpr uint16_t kOpAddResult = 0xb207;
// Delete (0x7208) is answered with 0xb208, edit (0x7209) with 0xb209. Both write verbs accept either.
constexpr uint16_t kOpDeleteAnswer = 0xb208;
constexpr uint16_t kOpEditAnswer = 0xb209;

} // namespace silkroad::smc::notice
