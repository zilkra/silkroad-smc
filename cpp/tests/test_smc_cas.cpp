// CAS plugin codec: golden bytes for every builder and layout/truncation cases
// for every parser. Golden bodies are written out by hand from the retail CAS.dll layouts cited at each test,
// never from CAS.md or the builder's own output. Layouts: CAS.dll (cited on each builder/parser in cas.cpp).
#include "check.h"
#include "cli.h"
#include "plugins/cas_verbs.h"
#include "silkroad/smc/plugins/cas.h"
#include "text_safe.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <sstream>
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

// Runs the console with an opener that only counts the connections (the verb body never runs).
int RunConsole(const std::vector<std::string> &words, int &connects) {
    silkroad::smc::SetSessionOpener([&connects](const std::string &, unsigned, const std::string &, const std::string &,
                                                std::ostream &, const std::function<int(silkroad::smc::Link &)> &) {
        ++connects;
        return 0;
    });
    std::vector<std::string> store = {"smc", "--gm", "127.0.0.1:15779", "--user", "op", "--pass-env", "SMC_CAS_TEST_PASS"};
    store.insert(store.end(), words.begin(), words.end());
    std::vector<char *> argv;
    for (auto &w : store) argv.push_back(w.data());
    std::ostringstream out;
    const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
    silkroad::smc::SetSessionOpener(nullptr);
    return rc;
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

    // 0x7418 / CAS.dll FUN_10005680: [u32 serial][u16 shard id][u16 len]character name[u16 len]conversation, built as a
    // CMassiveMsg (FUN_1001c390 / FUN_1001c790(0x7418) / FUN_1001c600) => 0x600d framing.
    {
        const silkroad::net::Packet inner = silkroad::smc::cas::BuildChatLogRequest(0x01020304u, 5, "Ch", "hi");
        const std::vector<uint8_t> body = {0x04, 0x03, 0x02, 0x01, 0x05, 0x00, 0x02, 0x00, 'C', 'h',
                                           0x02, 0x00, 'h', 'i'};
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
    // the conversation text is at most 4000 bytes (the console stops adding lines at 0xfa0)
    CHECK(silkroad::smc::cas::BuildChatLogRequest(1, 1, "Ch", std::string(4000, 'a')).opcode == 0x7418);
    CHECK(silkroad::smc::cas::BuildChatLogRequest(1, 1, "Ch", std::string(4001, 'a')).opcode == 0);
    done("test_smc_cas_build_chat_log");

    // 0x7419 / CAS.dll FUN_10010700: str begin, str end, u8 category, u8 finish type, u16 shard, u32 serial,
    // str report user, str report char, str target char (the u16 is the third number, `edi = 2` at 0x1001099a).
    {
        silkroad::smc::cas::SearchRequest req;
        req.begin = "2026-1-2 03:04:05";
        req.end = "E";
        req.category = 1;
        req.finish_type = 2;
        req.shard_id = 0x0304;
        req.serial = 0x05060708u;
        req.report_user = "x";
        req.report_char = "y";
        req.target_char = "z";
        CHECK(Bytes(silkroad::smc::cas::BuildSearch(req), 0x7419,
                    Cat({Str("2026-1-2 03:04:05"), Str("E"),
                         {0x01, 0x02, 0x04, 0x03, 0x08, 0x07, 0x06, 0x05},
                         Str("x"), Str("y"), Str("z")})));
        // the defaults mean "any": 0xff, 0xff, 0xffff, serial 0
        silkroad::smc::cas::SearchRequest bare;
        bare.begin = "a";
        bare.end = "b";
        CHECK(Bytes(silkroad::smc::cas::BuildSearch(bare), 0x7419,
                    Cat({Str("a"), Str("b"), {0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}, Str(""), Str(""), Str("")})));
    }
    done("test_smc_cas_build_search");

    // 0x741b / CAS.dll FUN_10007f10: [u16 shard id][u8 query by][u16 len]query, begin, end.
    CHECK(Bytes(silkroad::smc::cas::BuildSearchQuery(0x1234, 9, "q1", "a", "b"), 0x741b,
                {0x34, 0x12, 0x09, 0x02, 0x00, 'q', '1', 0x01, 0x00, 'a', 0x01, 0x00, 'b'}));
    done("test_smc_cas_build_search_query");


    // 0x7413 (push 0x7413 at image 0x1000b72a): one zero byte.
    CHECK(Bytes(silkroad::smc::cas::BuildListRequest(), 0x7413, {0x00}));
    done("test_smc_cas_build_list_request");

    // A string that does not fit the u16 length prefix yields no packet at all.
    {
        const std::string huge(70000, 'a');
        CHECK(silkroad::smc::cas::BuildCharLookup(huge).opcode == 0);
        CHECK(silkroad::smc::cas::BuildCharLookup(huge).body.empty());
        silkroad::smc::cas::SearchRequest req;
        req.target_char = huge;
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

    // 0x3417 / CAS.dll FUN_10005f00: [u8 event][u32 gmcallId], plus [u16 len]text for event 3.
    {
        silkroad::smc::cas::GmCallEvent ev;
        CHECK(silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {0x00, 0x07, 0x00, 0x00, 0x00}), ev, why));
        check::eq_u(ev.event, 0u, "smc_cas: 0x3417 event");
        check::eq_u(ev.gmcall_id, 7u, "smc_cas: 0x3417 id");
        check::is_true(!ev.has_text, "smc_cas: 0x3417 event 0 has no text");
        CHECK(silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {0x03, 0x07, 0x00, 0x00, 0x00, 0x03, 0x00, 'h', 'i', '!'}),
                                       ev, why));
        check::eq_u(ev.event, 3u, "smc_cas: 0x3417 event 3");
        check::is_true(ev.has_text && ev.text == "hi!", "smc_cas: 0x3417 event 3 text");
        // 0x3415 is the item update, not a GM-call event
        CHECK(!silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3415, {0x00, 0x07, 0x00, 0x00, 0x00}), ev, why));
    }
    done("test_smc_cas_parse_gm_call_event");

    // 0x3415 / CAS.dll FUN_1000d260: [u8 code][u8 flag], flag 2 = failure, else by code.
    {
        silkroad::smc::cas::ItemUpdate up;
        CHECK(silkroad::smc::cas::ParseItemUpdate(Pkt(0x3415, {0x01, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x07}), up, why));
        check::eq_u(up.code, 1u, "smc_cas: 0x3415 code");
        check::eq_u(up.cas_index, 42u, "smc_cas: 0x3415 cas index");
        check::eq_u(up.category, 7u, "smc_cas: 0x3415 category");
        CHECK(silkroad::smc::cas::ParseItemUpdate(
            Pkt(0x3415, {0x03, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x02, 0x00, 'g', 'm', 0x01, 0x00, 'm'}), up, why));
        check::is_true(up.cas_index == 43 && up.text1 == "gm" && up.text2 == "m", "smc_cas: 0x3415 drop charge strings");
        CHECK(silkroad::smc::cas::ParseItemUpdate(Pkt(0x3415, {0x05, 0x00, 0x2c, 0x00, 0x00, 0x00}), up, why));
        check::eq_u(up.cas_index, 44u, "smc_cas: 0x3415 processed");
        CHECK(silkroad::smc::cas::ParseItemUpdate(Pkt(0x3415, {0x00, 0x00, 0x01, 0x02, 0x03}), up, why));
        check::is_true(up.code == 0 && up.row.size() == 3, "smc_cas: 0x3415 new item keeps its row");
        // flag 2 = failed, nothing more is read
        CHECK(silkroad::smc::cas::ParseItemUpdate(Pkt(0x3415, {0x03, 0x02}), up, why));
        check::is_true(up.failed && up.code == 3, "smc_cas: 0x3415 failure");
        CHECK(!silkroad::smc::cas::ParseItemUpdate(Pkt(0x3415, {0x01, 0x00, 0x2a, 0x00, 0x00, 0x00}), up, why));
        CHECK(!silkroad::smc::cas::ParseItemUpdate(Pkt(0x3415, {0x02, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x02, 0x00, 'g'}), up, why));
        CHECK(!silkroad::smc::cas::ParseItemUpdate(Pkt(0x3417, {0x05, 0x00, 0x2c, 0x00, 0x00, 0x00}), up, why));
    }
    done("test_smc_cas_parse_item_update");

    // The console verbs: the upload of a conversation is not offered as a read (there is no `chat-log` verb), the searches
    // and the event listener read, the chat and item actions write and need --yes.
    {
#ifdef _WIN32
        _putenv_s("SMC_CAS_TEST_PASS", "pw");
#else
        setenv("SMC_CAS_TEST_PASS", "pw", 1);
#endif
        silkroad::smc::cas::RegisterCasVerbs();
        int connects = 0;
        check::eq_u(static_cast<unsigned>(RunConsole({"cas", "chat-log", "1", "2", "acc", "Ch", "--yes"}, connects)), 2u,
                    "smc_cas: no chat-log verb");
        check::eq_u(static_cast<unsigned>(connects), 0u, "smc_cas: no chat-log verb, no connection");
        check::eq_u(static_cast<unsigned>(RunConsole({"cas", "search", "a", "b", "255", "255", "65535", "0"}, connects)), 0u,
                    "smc_cas: search is a read");
        check::eq_u(static_cast<unsigned>(RunConsole({"cas", "query", "1", "2", "q", "a", "b"}, connects)), 0u,
                    "smc_cas: query is a read");
        check::eq_u(static_cast<unsigned>(connects), 2u, "smc_cas: the reads connect");
        connects = 0;
        check::eq_u(static_cast<unsigned>(RunConsole({"cas", "chat", "0", "5"}, connects)), 2u, "smc_cas: chat needs --yes");
        check::eq_u(static_cast<unsigned>(RunConsole({"cas", "action", "5"}, connects)), 2u, "smc_cas: action needs --yes");
        check::eq_u(static_cast<unsigned>(connects), 0u, "smc_cas: refused writes do not connect");
    }
    done("test_smc_cas_console_verbs");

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
        silkroad::smc::cas::GmCallEvent ev;
        CHECK(!silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {}), ev, why));
        CHECK(!silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {0x00, 0x07, 0x00}), ev, why));
        CHECK(!silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {0x03, 0x07, 0x00, 0x00, 0x00, 0x05}), ev, why));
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
        silkroad::smc::cas::GmCallEvent ev;
        CHECK(silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {0x00, 0x07, 0x00, 0x00, 0x00, 0xaa}), ev, why));
        silkroad::smc::cas::RelayError f;
        CHECK(silkroad::smc::cas::ParseRelayError(Pkt(0xb203, {0x02, 0x07, 0x00, 0x02, 0x73, 0x00}), f, why));
    }
    done("test_smc_cas_parse_trailing");

    // 0x3417 event 3's string: FUN_10007600 (CAS.dll FUN_10007600) clamps an over-long length to the bytes left.
    {
        silkroad::smc::cas::GmCallEvent ev;
        CHECK(silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {0x03, 0x07, 0x00, 0x00, 0x00, 0x05, 0x00, 'h'}), ev, why));
        CHECK(ev.has_text && ev.text == "h");
        CHECK(silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {0x03, 0x07, 0x00, 0x00, 0x00, 0xff, 0xff}), ev, why));
        CHECK(ev.has_text && ev.text.empty());
        CHECK(silkroad::smc::cas::ParseGmCallEvent(Pkt(0x3417, {0x03, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00}), ev, why));
        check::is_true(ev.has_text && ev.text.empty(), "smc_cas: 0x3417 empty chat text");
    }
    done("test_smc_cas_parse_string_clamped");

    // Server text printed in human-readable mode is neutralised: ESC[31m in a 0x3417 text -> \x1b[31m.
    {
        silkroad::smc::cas::GmCallEvent ev;
        CHECK(silkroad::smc::cas::ParseGmCallEvent(
            Pkt(0x3417, {0x03, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x1b, '[', '3', '1', 'm', 0x7f}), ev, why));
        CHECK(silkroad::smc::SafeText(ev.text) == "\\x1b[31m\\x7f");
        CHECK(silkroad::smc::SafeText("plain \xc3\xa9") == "plain \xc3\xa9");
    }
    done("test_smc_cas_safe_text");

    return 0;
}
