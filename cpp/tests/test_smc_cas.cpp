// CAS plugin codec: golden bytes for every builder and layout/truncation cases
// for every parser. Golden bodies are written out by hand from the retail export CAS.dll lines cited at each test,
// never from CAS.md or the builder's own output. Layouts: CAS.dll (cited on each builder/parser in cas.cpp).
#include "check.h"
#include "silkroad/smc/plugins/cas.h"
#include "text_safe.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

#define CHECK(c) check::is_true((c), "smc_cas: " #c)

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

bool Bytes(const silkroad::net::Packet &p, uint16_t op, const std::vector<uint8_t> &want) {
    return p.opcode == op && p.body == want;
}

// Builds the vector for a literal byte list, so a golden test reads as bytes.
std::vector<uint8_t> Cat(std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> out;
    for (const auto &p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

std::vector<uint8_t> Str(const char *s) {
    std::vector<uint8_t> out = {static_cast<uint8_t>(std::strlen(s)), 0x00};
    out.insert(out.end(), s, s + std::strlen(s));
    return out;
}

}  // namespace

int run_smc_cas_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    std::string why;

    // ---- builders: one golden-bytes test per builder -------------------------------------------
    // 0x4009 / CAS.dll: [u16 len][name].
    CHECK(Bytes(silkroad::smc::cas::BuildCharLookup("Abc"), 0x4009, {0x03, 0x00, 'A', 'b', 'c'}));
    CHECK(Bytes(silkroad::smc::cas::BuildCharLookup(""), 0x4009, {0x00, 0x00}));
    done("test_smc_cas_build_char_lookup");

    // 0x400a / CAS.dll: [u8 flag][u16 len][name].
    CHECK(Bytes(silkroad::smc::cas::BuildCharLookupFlagged(1, "xy"), 0x400a, {0x01, 0x02, 0x00, 'x', 'y'}));
    done("test_smc_cas_build_char_lookup_flagged");

    // 0x7416 / CAS.dll: [u8 op][u32 arg] (+[u16 len]text for op 2).
    {
        silkroad::smc::cas::ChatSessionOp op;
        op.op = 2;
        op.arg = 0x11223344u;
        op.text = "hi";
        CHECK(Bytes(silkroad::smc::cas::BuildChatSessionOp(op), 0x7416,
                    {0x02, 0x44, 0x33, 0x22, 0x11, 0x02, 0x00, 'h', 'i'}));
        silkroad::smc::cas::ChatSessionOp close;
        close.op = 1;
        close.arg = 7;
        CHECK(Bytes(silkroad::smc::cas::BuildChatSessionOp(close), 0x7416, {0x01, 0x07, 0x00, 0x00, 0x00}));
        // an empty chat line still carries its zero-length string
        silkroad::smc::cas::ChatSessionOp empty;
        empty.op = 2;
        empty.arg = 0;
        CHECK(Bytes(silkroad::smc::cas::BuildChatSessionOp(empty), 0x7416, {0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}));
    }
    done("test_smc_cas_build_chat_session");

    // 0x7418 / CAS.dll: [u32 key][u16 field][u16 len]account[u16 len]char, built as a CMassiveMsg
    // (FUN_1001c390 / FUN_1001c790(0x7418) / FUN_1001c600) => 0x600d framing.
    {
        const silkroad::net::Packet inner = silkroad::smc::cas::BuildChatLogRequest(0x01020304u, 5, "acc", "Ch");
        const std::vector<uint8_t> body = {0x04, 0x03, 0x02, 0x01, 0x05, 0x00, 0x03, 0x00, 'a', 'c', 'c',
                                           0x02, 0x00, 'C', 'h'};
        CHECK(Bytes(inner, 0x7418, body));
        const auto frames = silkroad::smc::cas::MassiveFrames(inner);
        check::eq_u(static_cast<unsigned>(frames.size()), 2u, "smc_cas: 0x7418 massive frame count");
        if (frames.size() == 2) {
            // announce: [01][u16 chunks = 1][u16 inner opcode 0x7418]; data: [00][body]
            CHECK(Bytes(frames[0], 0x600d, {0x01, 0x01, 0x00, 0x18, 0x74}));
            std::vector<uint8_t> data = {0x00};
            data.insert(data.end(), body.begin(), body.end());
            CHECK(Bytes(frames[1], 0x600d, data));
        }
        // a body past one chunk (4090 bytes) is split: 4090 + 10 -> two data frames
        silkroad::net::Packet big;
        big.opcode = 0x3414;
        big.body.assign(4100, 0xab);
        const auto bf = silkroad::smc::cas::MassiveFrames(big);
        check::eq_u(static_cast<unsigned>(bf.size()), 3u, "smc_cas: massive split frame count");
        if (bf.size() == 3) {
            CHECK(Bytes(bf[0], 0x600d, {0x01, 0x02, 0x00, 0x14, 0x34}));
            check::eq_u(static_cast<unsigned>(bf[1].body.size()), 4091u, "smc_cas: massive first chunk size");
            check::eq_u(static_cast<unsigned>(bf[2].body.size()), 11u, "smc_cas: massive second chunk size");
        }
    }
    done("test_smc_cas_build_chat_log");

    // 0x7419 / CAS.dll FUN_10002dd0: FUN_10002dd0 x2, FUN_10002390 x4, FUN_10002dd0 x3 => FIVE strings:
    // str, str, u8, u8, u32, u32, str, str, str.
    {
        silkroad::smc::cas::SearchRequest req;
        req.text1 = "acc";
        req.text2 = "A";
        req.flag1 = 1;
        req.flag2 = 2;
        req.value1 = 0x01020304u;
        req.value2 = 0x05060708u;
        req.text3 = "x";
        req.text4 = "y";
        req.text5 = "z";
        CHECK(Bytes(silkroad::smc::cas::BuildSearch(req), 0x7419,
                    Cat({Str("acc"), Str("A"),
                         {0x01, 0x02, 0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05},
                         Str("x"), Str("y"), Str("z")})));
        silkroad::smc::cas::SearchRequest bare;
        bare.text1 = "a";
        bare.text2 = "b";
        CHECK(Bytes(silkroad::smc::cas::BuildSearch(bare), 0x7419,
                    Cat({Str("a"), Str("b"), {0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Str(""), Str(""), Str("")})));
    }
    done("test_smc_cas_build_search");

    // 0x741b / CAS.dll: [u16 category][u8 flag][u16 len]str1, str2, query.
    CHECK(Bytes(silkroad::smc::cas::BuildSearchQuery(0x1234, 9, "a", "b", "q1"), 0x741b,
                {0x34, 0x12, 0x09, 0x01, 0x00, 'a', 0x01, 0x00, 'b', 0x02, 0x00, 'q', '1'}));
    done("test_smc_cas_build_search_query");

    // 0x3414: [u8 action][u32 casIndex] + the retail tail per site.
    {
        // literal action 2, then the u32, no tail.
        silkroad::smc::cas::ItemAction none;
        none.action = 2;
        none.cas_index = 42;
        CHECK(Bytes(silkroad::smc::cas::BuildItemAction(none), 0x3414, {0x02, 0x2a, 0x00, 0x00, 0x00}));
        // u8, u32, u8 flag.
        silkroad::smc::cas::ItemAction flagged;
        flagged.action = 4;
        flagged.cas_index = 1;
        flagged.has_flag = true;
        flagged.flag = 5;
        CHECK(Bytes(silkroad::smc::cas::BuildItemAction(flagged), 0x3414, {0x04, 0x01, 0x00, 0x00, 0x00, 0x05}));
        // three-string shape -- u8, u32, then THREE [u16 len] strings.
        silkroad::smc::cas::ItemAction a0;
        a0.action = 0;
        a0.cas_index = 1;
        a0.strings = {"yes", "no", "z"};
        CHECK(Bytes(silkroad::smc::cas::BuildItemAction(a0), 0x3414,
                    Cat({{0x00, 0x01, 0x00, 0x00, 0x00}, Str("yes"), Str("no"), Str("z")})));
        // and two-string shape -- u8, u32, then TWO strings.
        silkroad::smc::cas::ItemAction a1;
        a1.action = 1;
        a1.cas_index = 2;
        a1.strings = {"p", "q"};
        CHECK(Bytes(silkroad::smc::cas::BuildItemAction(a1), 0x3414,
                    Cat({{0x01, 0x02, 0x00, 0x00, 0x00}, Str("p"), Str("q")})));
        silkroad::smc::cas::ItemAction a2 = a1;
        a2.action = 2;
        CHECK(Bytes(silkroad::smc::cas::BuildItemAction(a2), 0x3414,
                    Cat({{0x02, 0x02, 0x00, 0x00, 0x00}, Str("p"), Str("q")})));
        // the action byte is a free input: the tail shape does not depend on its value
        silkroad::smc::cas::ItemAction free3 = a0;
        free3.action = 0x7f;
        CHECK(Bytes(silkroad::smc::cas::BuildItemAction(free3), 0x3414,
                    Cat({{0x7f, 0x01, 0x00, 0x00, 0x00}, Str("yes"), Str("no"), Str("z")})));
    }
    done("test_smc_cas_build_item_action");

    // 0x741a / CAS.dll 0x100122e4 (push 0x741a at image 0x100122e4): [u8 category][u16 len]begin[u16 len]end.
    CHECK(Bytes(silkroad::smc::cas::BuildStatistics(7, "20260101", "20260131"), 0x741a,
                Cat({std::vector<uint8_t>{0x07}, Str("20260101"), Str("20260131")})));
    done("test_smc_cas_build_statistics");

    // 0x7413 (push 0x7413 at image 0x1000b72a): one zero byte.
    CHECK(Bytes(silkroad::smc::cas::BuildListRequest(), 0x7413, {0x00}));
    done("test_smc_cas_build_list_request");

    // A string that does not fit the u16 length prefix yields no packet at all.
    {
        const std::string huge(70000, 'a');
        CHECK(silkroad::smc::cas::BuildCharLookup(huge).opcode == 0);
        CHECK(silkroad::smc::cas::BuildCharLookup(huge).body.empty());
        silkroad::smc::cas::SearchRequest req;
        req.text5 = huge;
        CHECK(silkroad::smc::cas::BuildSearch(req).opcode == 0);
    }
    done("test_smc_cas_build_overlong_string");

    // ---- parsers: layout, truncation, trailing bytes --------------------------------------------
    // 0xb416 / CAS.dll: [u8 op][u8 result]; result 2 = failure with no tail; else op 0 = u32,u32;
    // op 1 = u32; op 2 = u32 + [u16 len]text.
    {
        silkroad::smc::cas::ChatSessionResult res;
        CHECK(silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x02, 0x02}), res, why));
        check::eq_u(res.operation, 2u, "smc_cas: 0xb416 operation");
        check::eq_u(res.result, 2u, "smc_cas: 0xb416 failure result");
        CHECK(!res.has_tail);
        // op 0 with result 2 still reads one u32
        CHECK(silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x00, 0x02, 0x33, 0x00, 0x00, 0x00}), res, why));
        CHECK(res.has_tail);
        check::eq_u(res.id1, 0x33u, "smc_cas: 0xb416 op0 failure u32");
        CHECK(silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x01, 0x02}), res, why) && !res.has_tail);
        CHECK(silkroad::smc::cas::ParseChatSessionResult(
            Pkt(0xb416, {0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00}), res, why));
        check::eq_u(res.operation, 0u, "smc_cas: 0xb416 invite");
        check::eq_u(res.result, 0u, "smc_cas: 0xb416 ok");
        check::eq_u(res.id1, 0x11u, "smc_cas: 0xb416 op0 id1");
        check::eq_u(res.id2, 0x22u, "smc_cas: 0xb416 op0 id2");
        CHECK(silkroad::smc::cas::ParseChatSessionResult(
            Pkt(0xb416, {0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0xee, 0xee}), res, why));
        check::eq_u(res.id1, 5u, "smc_cas: 0xb416 op1 id");
        CHECK(silkroad::smc::cas::ParseChatSessionResult(
            Pkt(0xb416, {0x02, 0x01, 0x09, 0x00, 0x00, 0x00, 0x02, 0x00, 'o', 'k'}), res, why));
        check::eq_u(res.id1, 9u, "smc_cas: 0xb416 op2 id");
        CHECK(res.has_text && res.text == "ok");
        CHECK(silkroad::smc::cas::ParseChatSessionResult(
            Pkt(0xb416, {0x02, 0x01, 0x09, 0x00, 0x00, 0x00, 0xff, 0x00, 'o'}), res, why));
        CHECK(res.text == "o");
    }
    done("test_smc_cas_parse_chat_session");

    // 0x3415 / CAS.dll: [u8 event][u32 gmcallId], plus [u16 len]text for event 3.
    {
        silkroad::smc::cas::ItemEvent ev;
        CHECK(silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {0x00, 0x07, 0x00, 0x00, 0x00}), ev, why));
        check::eq_u(ev.event, 0u, "smc_cas: 0x3415 event");
        check::eq_u(ev.gmcall_id, 7u, "smc_cas: 0x3415 id");
        check::is_true(!ev.has_text, "smc_cas: 0x3415 event 0 has no text");
        CHECK(silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {0x03, 0x07, 0x00, 0x00, 0x00, 0x03, 0x00, 'h', 'i', '!'}),
                                       ev, why));
        check::eq_u(ev.event, 3u, "smc_cas: 0x3415 event 3");
        check::is_true(ev.has_text && ev.text == "hi!", "smc_cas: 0x3415 event 3 text");
    }
    done("test_smc_cas_parse_item_event");

    // 0xb203 / console-session.md c3: [u8 02][u16 body][u16 opcode].
    {
        silkroad::smc::cas::RelayError f;
        CHECK(silkroad::smc::cas::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x02, 0x73}), f, why));
        check::eq_u(f.body_id, 7u, "smc_cas: 0xb203 body id");
        check::eq_u(f.opcode, 0x7302u, "smc_cas: 0xb203 inner opcode");
    }
    done("test_smc_cas_parse_relay_failure");

    // The opaque answers: opcode checked, body kept verbatim, no length opinion.
    {
        const std::vector<uint8_t> body = {0xde, 0xad, 0xbe, 0xef};
        silkroad::smc::cas::RawResult raw;
        CHECK(silkroad::smc::cas::ParseListResult(Pkt(0xb413, body), raw, why) && raw.body == body);
        CHECK(silkroad::smc::cas::ParseStatisticsResult(Pkt(0xb41a, body), raw, why) && raw.body == body);
        CHECK(silkroad::smc::cas::ParseChatLogResult(Pkt(0xb418, body), raw, why) && raw.body == body);
        CHECK(silkroad::smc::cas::ParseSearchResult(Pkt(0xb419, body), raw, why) && raw.body == body);
        CHECK(silkroad::smc::cas::ParseQuerySearchResult(Pkt(0xb41b, body), raw, why) && raw.body == body);
        CHECK(silkroad::smc::cas::ParseItemList(Pkt(0x3417, body), raw, why) && raw.body == body);
        CHECK(silkroad::smc::cas::ParseCharLookup(Pkt(0x8009, body), raw, why) && raw.body == body);
        CHECK(silkroad::smc::cas::ParseCharLookupFlagged(Pkt(0x800a, body), raw, why) && raw.body == body);
        // an empty body is still "the answer arrived"
        raw.body = {0x99};
        CHECK(silkroad::smc::cas::ParseSearchResult(Pkt(0xb419, {}), raw, why) && raw.body.empty());
        // every one of them refuses a different opcode with a reason
        why.clear();
        CHECK(!silkroad::smc::cas::ParseStatisticsResult(Pkt(0xb413, body), raw, why) && !why.empty());
        CHECK(!silkroad::smc::cas::ParseListResult(Pkt(0xb418, body), raw, why));
        CHECK(!silkroad::smc::cas::ParseChatLogResult(Pkt(0xb419, body), raw, why));
        CHECK(!silkroad::smc::cas::ParseSearchResult(Pkt(0xb41a, body), raw, why));
        CHECK(!silkroad::smc::cas::ParseStatisticsResult(Pkt(0xb41b, body), raw, why));
        CHECK(!silkroad::smc::cas::ParseQuerySearchResult(Pkt(0xb413, body), raw, why));
        CHECK(!silkroad::smc::cas::ParseItemList(Pkt(0x3415, body), raw, why));
        CHECK(!silkroad::smc::cas::ParseCharLookup(Pkt(0x800a, body), raw, why));
        CHECK(!silkroad::smc::cas::ParseCharLookupFlagged(Pkt(0x8009, body), raw, why));
    }
    done("test_smc_cas_parse_opaque");

    // Truncation of a fixed field is refused.
    {
        silkroad::smc::cas::ChatSessionResult res;
        CHECK(!silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {}), res, why));
        CHECK(!silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x02}), res, why));
        CHECK(!silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x00, 0x02, 0x33}), res, why));
        CHECK(!silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x00, 0x00, 0x01, 0x00, 0x00, 0x00}), res, why));
        CHECK(!silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x01, 0x00, 0x01, 0x00}), res, why));
        CHECK(!silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05}), res, why));
        silkroad::smc::cas::ItemEvent ev;
        CHECK(!silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {}), ev, why));
        CHECK(!silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {0x00, 0x07, 0x00}), ev, why));
        CHECK(!silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {0x03, 0x07, 0x00, 0x00, 0x00, 0x05}), ev, why));
        silkroad::smc::cas::RelayError f;
        CHECK(!silkroad::smc::cas::ParseRelayError(Pkt(0xb203, {}), f, why));
        CHECK(!silkroad::smc::cas::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x02}), f, why));
        CHECK(!silkroad::smc::cas::ParseRelayError(Pkt(0xb203, {0x01, 0x07, 0x00, 0x02, 0x73}), f, why));
    }
    done("test_smc_cas_parse_truncated");

    // Retail does not reject trailing bytes: neither do the parsers.
    {
        silkroad::smc::cas::ChatSessionResult res;
        CHECK(silkroad::smc::cas::ParseChatSessionResult(Pkt(0xb416, {0x02, 0x02, 0x00}), res, why));
        silkroad::smc::cas::ItemEvent ev;
        CHECK(silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {0x00, 0x07, 0x00, 0x00, 0x00, 0xaa}), ev, why));
        silkroad::smc::cas::RelayError f;
        CHECK(silkroad::smc::cas::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x02, 0x73, 0x00}), f, why));
    }
    done("test_smc_cas_parse_trailing");

    // 0x3415 event 3's string: FUN_10007600 (CAS.dll FUN_10007600) clamps an over-long length to the bytes left.
    {
        silkroad::smc::cas::ItemEvent ev;
        CHECK(silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {0x03, 0x07, 0x00, 0x00, 0x00, 0x05, 0x00, 'h'}), ev, why));
        CHECK(ev.has_text && ev.text == "h");
        CHECK(silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {0x03, 0x07, 0x00, 0x00, 0x00, 0xff, 0xff}), ev, why));
        CHECK(ev.has_text && ev.text.empty());
        CHECK(silkroad::smc::cas::ParseItemEvent(Pkt(0x3415, {0x03, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00}), ev, why));
        check::is_true(ev.has_text && ev.text.empty(), "smc_cas: 0x3415 empty chat text");
    }
    done("test_smc_cas_parse_string_clamped");

    // Server text printed in human-readable mode is neutralised: ESC[31m in a 0x3415 text -> \x1b[31m.
    {
        silkroad::smc::cas::ItemEvent ev;
        CHECK(silkroad::smc::cas::ParseItemEvent(
            Pkt(0x3415, {0x03, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x1b, '[', '3', '1', 'm', 0x7f}), ev, why));
        CHECK(silkroad::smc::SafeText(ev.text) == "\\x1b[31m\\x7f");
        CHECK(silkroad::smc::SafeText("plain \xc3\xa9") == "plain \xc3\xa9");
    }
    done("test_smc_cas_safe_text");

    return 0;
}
