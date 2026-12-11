#pragma once

// Notice.dll codec: the launcher-notice article editor (three writes, one list).
// Spec: docs/plugins/Notice.md. Export: Notice.dll.
//
// Every request goes straight to the GlobalManager over the console's own link (the plugin sends
// through DAT_1007dc90, e.g. :3207), so the caller uses Link::Send, not SendToShard.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <vector>

namespace smc::notice {

// 0x7207 add notice article (:3203, send :3207): content id (ONE byte, fixed by the retail GlobalManager reader), subject, text.
silkroad::net::Packet BuildAddNotice(uint8_t content_id, const std::string &subject, const std::string &text);

// 0x7209 edit notice article (:3121, send :3125): id, subject, text. (Its id slot is object+0x4008c, the
// same as delete's :3039; add's id slot is +0x40088, :3204.)
silkroad::net::Packet BuildEditNotice(uint32_t id, const std::string &subject, const std::string &text);

// 0x7208 delete notice article (:3038, send :3040): id only.
silkroad::net::Packet BuildDeleteNotice(uint32_t id);

// 0x7206 list notice articles. This DLL registers the 0xb206 answer (:2740) but has no 0x7206 send site; the
// request is [u8 content id], read by the retail GlobalManager (sub_449a20, :94536-94553).
silkroad::net::Packet BuildListNotices(uint8_t content_id = 0);

// One list row (:2857-:2861): id u32, flag u8, subject, text, then 16 bytes.
struct NoticeArticle {
    uint32_t id = 0;
    uint8_t flag = 0;      // CAPTURE_GATED: read but never used by the plugin (:2858)
    std::string subject;
    std::string text;
    // The 16 bytes read into node+0x40 (:2861) are the "EditDate" column (the list's second column header
    // :2731, the second cell :2866 is formatted from them by FUN_1000c690). CAPTURE_GATED: the byte layout
    // (a 16-byte SYSTEMTIME-like value is likely) is not shown, so they are kept raw.
    uint8_t edit_date[16] = {};
};

// 0xb206 notice article list (:2805): result u8 (2 = the query failed, :2830), then u8 more + rows;
// result 2 carries no rows.
struct NoticeListResult {
    uint8_t result = 0;
    std::vector<NoticeArticle> articles;
};

bool ParseNoticeList(const silkroad::net::Packet &pkt, NoticeListResult &out, std::string &why);

// 0xb207/0xb208/0xb209: the three write answers. CAPTURE_GATED: their handlers are bare LAB_ labels
// (:2741-:2743) the export never decompiled, so no body is fixed. The parser is lenient and makes no
// retail claim: any body is accepted; when one is present its first byte is reported as `result` (the
// family's usual layout, an assumption).
struct NoticeWriteResult {
    bool has_result = false;
    uint8_t result = 0;
};

// Add: expects 0xb207 (request 0x7207 + 0x4000).
bool ParseAddNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why);
// Edit (0x7209) and delete (0x7208): by the 7xxx->bxxx rule the answers are 0xb209 / 0xb208, but the export
// registers 0xb208 -> label :2742 and 0xb209 -> label :2743 without bodies, so which answers which is
// CAPTURE_GATED. Both parsers accept either opcode; the verbs wait for either.
bool ParseEditNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why);
bool ParseDeleteNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why);


// Opcodes the codec and the verbs both use (one copy, shared here).
constexpr uint16_t kOpNoticeList = 0xb206;
constexpr uint16_t kOpAddResult = 0xb207;
// CAPTURE_GATED: request 0x7208 delete / 0x7209 edit, so by 7xxx->bxxx the answers are 0xb208 / 0xb209
// respectively (the handlers at :2742/:2743 are bare labels). Both write verbs accept either.
constexpr uint16_t kOpDeleteAnswer = 0xb208;
constexpr uint16_t kOpEditAnswer = 0xb209;

} // namespace smc::notice
