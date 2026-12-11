#include "smc/plugins/notice.h"

#include <chrono>
#include <cstdio>

namespace smc::notice {

namespace {

constexpr uint16_t kOpListNotices = 0x7206;
constexpr uint16_t kOpAddNotice = 0x7207;
constexpr uint16_t kOpDeleteNotice = 0x7208;
constexpr uint16_t kOpEditNotice = 0x7209;

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PutU32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v >> 16));
    b.push_back(static_cast<uint8_t>(v >> 24));
}

// [u16 len][bytes] -- FUN_10003610 (Notice.dll FUN_10003610; length :4023, characters :4025).
void PutStr(std::vector<uint8_t> &b, const std::string &s) {
    PutU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

// A bounds-checked read cursor; it never reads past the body.
class Reader {
public:
    explicit Reader(const std::vector<uint8_t> &body) : body_(body) {}

    bool U8(uint8_t &v) {
        if (at_ + 1 > body_.size()) return false;
        v = body_[at_++];
        return true;
    }
    bool U16(uint16_t &v) {
        if (at_ + 2 > body_.size()) return false;
        v = static_cast<uint16_t>(body_[at_] | (body_[at_ + 1] << 8));
        at_ += 2;
        return true;
    }
    bool U32(uint32_t &v) {
        if (at_ + 4 > body_.size()) return false;
        v = static_cast<uint32_t>(body_[at_]) | (static_cast<uint32_t>(body_[at_ + 1]) << 8) |
            (static_cast<uint32_t>(body_[at_ + 2]) << 16) | (static_cast<uint32_t>(body_[at_ + 3]) << 24);
        at_ += 4;
        return true;
    }
    bool Bytes(size_t n, std::string &out) {
        if (at_ + n > body_.size()) return false;
        out.assign(body_.begin() + static_cast<long>(at_), body_.begin() + static_cast<long>(at_ + n));
        at_ += n;
        return true;
    }
    bool Raw(uint8_t *dst, size_t n) {
        if (at_ + n > body_.size()) return false;
        for (size_t i = 0; i < n; ++i) dst[i] = body_[at_ + i];
        at_ += n;
        return true;
    }

private:
    const std::vector<uint8_t> &body_;
    size_t at_ = 0;
};

// FUN_10003720 (Notice.dll FUN_10003720): [u16 len][bytes], the length read as 2 bytes (:4054).
bool ReadStr(Reader &r, std::string &out, const char *what, std::string &why) {
    uint16_t len = 0;
    if (!r.U16(len)) {
        why = std::string("truncated ") + what + " length";
        return false;
    }
    if (!r.Bytes(len, out)) {
        why = std::string(what) + " length past the end of the body";
        return false;
    }
    return true;
}

// The id is a raw dword append (:3039, :3122, :3204); CAPTURE_GATED: the append width is not in the
// export, and all three slots are dwords. Add's slot is object+0x40088 (:3204), edit/delete's +0x4008c.
void PutId(std::vector<uint8_t> &b, uint32_t id) { PutU32(b, id); }

} // namespace

// FUN_10002170 @ Notice.dll FUN_10002170: 0x7207, content id, subject, text. The first field is ONE byte: the retail
// GlobalManager reads it with the u8 reader (GlobalManager.exe.bn.c sub_449a90 -> sub_411110, :94557-94633) and
// answers 0xb207 (live check 2026-12-11). Notice.dll's own append width is not shown by its export.
silkroad::net::Packet BuildAddNotice(uint8_t content_id, const std::string &subject, const std::string &text) {
    silkroad::net::Packet p;
    p.opcode = kOpAddNotice;
    p.body.push_back(content_id);
    PutStr(p.body, subject);
    PutStr(p.body, text);
    return p;
}

// FUN_10001f80 @ Notice.dll FUN_10001f80: 0x7209, id, subject, text.
silkroad::net::Packet BuildEditNotice(uint32_t id, const std::string &subject, const std::string &text) {
    silkroad::net::Packet p;
    p.opcode = kOpEditNotice;
    PutId(p.body, id);
    PutStr(p.body, subject);
    PutStr(p.body, text);
    return p;
}

// The delete branch @ Notice.dll: 0x7208, id only.
silkroad::net::Packet BuildDeleteNotice(uint32_t id) {
    silkroad::net::Packet p;
    p.opcode = kOpDeleteNotice;
    PutId(p.body, id);
    return p;
}

// The request is [u8 content id]: GlobalManager.exe.bn.c sub_449a20 (:94536-94553) reads one byte and selects
// "_Notice where ContentID = %d". An empty body made the retail GlobalManager close the session (live check
// 2026-12-11); with the byte it answers 0xb206.
silkroad::net::Packet BuildListNotices(uint8_t content_id) {
    silkroad::net::Packet p;
    p.opcode = kOpListNotices;
    p.body.push_back(content_id);
    return p;
}

// FUN_10001420 @ Notice.dll FUN_10001420: result u8 (:2830), then more u8 (:2837) and per row id u32
// (:2857), flag u8 (:2858), subject (:2859), text (:2860), 16-byte EditDate (:2861), more u8 (:2872).
bool ParseNoticeList(const silkroad::net::Packet &pkt, NoticeListResult &out, std::string &why) {
    out = NoticeListResult();
    why.clear();
    if (pkt.opcode != kOpNoticeList) {
        why = "not a 0xb206 notice-list answer";
        return false;
    }
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == 2) return true;   // "query article failed..." -- the handler returns before the row loop
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated row flag";
        return false;
    }
    while (more != 0) {
        NoticeArticle a;
        if (!r.U32(a.id)) {
            why = "truncated article id";
            return false;
        }
        if (!r.U8(a.flag)) {
            why = "truncated article flag";
            return false;
        }
        if (!ReadStr(r, a.subject, "subject", why)) return false;
        if (!ReadStr(r, a.text, "text", why)) return false;
        if (!r.Raw(a.edit_date, sizeof(a.edit_date))) {
            why = "truncated 16-byte EditDate";
            return false;
        }
        out.articles.push_back(a);
        if (!r.U8(more)) {
            why = "truncated row flag";
            return false;
        }
    }
    return true;   // retail reads only what the handler consumes: trailing bytes are ignored
}

namespace {

// CAPTURE_GATED: the three write-answer bodies were not decompiled (:2741-:2743). Lenient and not a
// retail claim: any body is accepted; body[0], when present, is reported as `result`.
bool ParseWriteResult(const silkroad::net::Packet &pkt, uint16_t opcode_a, uint16_t opcode_b, NoticeWriteResult &out,
                      std::string &why) {
    out = NoticeWriteResult();
    why.clear();
    if (pkt.opcode != opcode_a && pkt.opcode != opcode_b) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "not a 0x%04x write answer", static_cast<unsigned>(opcode_a));
        why = buf;
        return false;
    }
    if (!pkt.body.empty()) {
        out.has_result = true;
        out.result = pkt.body[0];
    }
    return true;
}

} // namespace

bool ParseAddNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why) {
    return ParseWriteResult(pkt, kOpAddResult, kOpAddResult, out, why);
}

bool ParseEditNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why) {
    return ParseWriteResult(pkt, kOpEditAnswer, kOpDeleteAnswer, out, why);
}

bool ParseDeleteNoticeResult(const silkroad::net::Packet &pkt, NoticeWriteResult &out, std::string &why) {
    return ParseWriteResult(pkt, kOpDeleteAnswer, kOpEditAnswer, out, why);
}

} // namespace smc::notice