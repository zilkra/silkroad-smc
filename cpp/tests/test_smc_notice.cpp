// Notice codec: the three write requests, the list request, and the four answer bodies
// (docs/plugins/Notice.md; export lines cited in the codec).
#include "check.h"
#include "cli.h"
#include "silkroad/smc/plugins/notice.h"
#include "plugins/notice_verbs.h"

#include <cstdint>
#include <cstdlib>
#include <sstream>
#include <string>
#include <vector>

namespace {

void SetEnv(const char *k, const char *v) {
#ifdef _WIN32
    _putenv_s(k, v);
#else
    if (*v) setenv(k, v, 1); else unsetenv(k);
#endif
}

std::string Hex(const std::vector<uint8_t> &b) {
    static const char *kDigits = "0123456789abcdef";
    std::string s;
    for (uint8_t v : b) {
        s.push_back(kDigits[v >> 4]);
        s.push_back(kDigits[v & 0x0f]);
    }
    return s;
}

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

// result u8, more u8, then one row: id u32, flag u8, subject, text, 16-byte EditDate, more u8.
std::vector<uint8_t> ListBody() {
    std::vector<uint8_t> b;
    b.push_back(0);             // result: anything but 2 -> rows follow
    b.push_back(1);             // more
    PushU32(b, 7);              // id
    b.push_back(3);             // flag
    PushStr(b, "hello");        // subject
    PushStr(b, "article body"); // text
    for (uint8_t i = 0; i < 16; ++i) b.push_back(static_cast<uint8_t>(0xa0 + i));   // EditDate 16 bytes
    b.push_back(0);             // more: end
    return b;
}

void test_notice_build_add_golden() {
    const std::string subject = "hello";
    const std::string text = "article body";
    const silkroad::net::Packet p = silkroad::smc::notice::BuildAddNotice(0x04, subject, text);   // content id: ONE byte

    std::vector<uint8_t> want = {0x04, 0x05, 0x00};
    want.insert(want.end(), subject.begin(), subject.end());
    want.push_back(0x0c);
    want.push_back(0x00);
    want.insert(want.end(), text.begin(), text.end());

    check::eq_u(p.opcode, 0x7207, "notice build add opcode");
    check::eq(Hex(p.body), Hex(want), "notice build add body");
}

void test_notice_build_edit_golden() {
    const std::string subject = "s";
    const std::string text = "tt";
    const silkroad::net::Packet p = silkroad::smc::notice::BuildEditNotice(0x0000002a, subject, text);

    std::vector<uint8_t> want = {0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x73, 0x02, 0x00, 0x74, 0x74};

    check::eq_u(p.opcode, 0x7209, "notice build edit opcode");
    check::eq(Hex(p.body), Hex(want), "notice build edit body");
}

void test_notice_build_delete_golden() {
    const silkroad::net::Packet p = silkroad::smc::notice::BuildDeleteNotice(0x0000002a);

    std::vector<uint8_t> want = {0x2a, 0x00, 0x00, 0x00};

    check::eq_u(p.opcode, 0x7208, "notice build delete opcode");
    check::eq(Hex(p.body), Hex(want), "notice build delete body");
}

void test_notice_build_list_golden() {
    const silkroad::net::Packet p = silkroad::smc::notice::BuildListNotices(3);
    check::eq_u(p.opcode, 0x7206, "notice build list opcode");
    check::eq(Hex(p.body), Hex(std::vector<uint8_t>{0x03}), "notice build list body is the u8 content id");
}

void test_notice_parse_list_golden() {
    silkroad::smc::notice::NoticeListResult r;
    std::string why;
    check::is_true(silkroad::smc::notice::ParseNoticeList(Pkt(0xb206, ListBody()), r, why), "notice parse list golden");
    check::eq(why, "", "notice parse list golden reason");
    check::eq_u(r.result, 0, "notice list result");
    check::eq_u(static_cast<unsigned>(r.articles.size()), 1, "notice list rows");
    if (r.articles.size() == 1) {
        const auto &a = r.articles[0];
        check::eq_u(a.id, 7, "notice article id");
        check::eq_u(a.flag, 3, "notice article flag");
        check::eq(a.subject, "hello", "notice article subject");
        check::eq(a.text, "article body", "notice article text");
        check::eq_u(a.edit_date[0], 0xa0, "notice article edit_date[0]");
        check::eq_u(a.edit_date[15], 0xaf, "notice article edit_date[15]");
    }
}

void test_notice_parse_list_failure_result() {
    std::vector<uint8_t> body = {2};   // "query article failed..."
    silkroad::smc::notice::NoticeListResult r;
    std::string why;
    check::is_true(silkroad::smc::notice::ParseNoticeList(Pkt(0xb206, body), r, why), "notice parse list result 2");
    check::eq_u(r.result, 2, "notice list result 2 value");
    check::eq_u(static_cast<unsigned>(r.articles.size()), 0, "notice list result 2 rows");
}

void test_notice_parse_list_wrong_opcode() {
    silkroad::smc::notice::NoticeListResult r;
    std::string why;
    check::is_true(!silkroad::smc::notice::ParseNoticeList(Pkt(0xb207, ListBody()), r, why), "notice parse list wrong opcode");
    check::is_true(!why.empty(), "notice list wrong opcode reason");
}

void test_notice_parse_list_string_past_end() {
    std::vector<uint8_t> body = {0, 1};
    PushU32(body, 1);       // id
    body.push_back(0);      // flag
    PushU16(body, 10);      // subject length 10 ...
    body.push_back('a');    // ... but only three bytes follow
    body.push_back('b');
    body.push_back('c');
    silkroad::smc::notice::NoticeListResult r;
    std::string why;
    check::is_true(!silkroad::smc::notice::ParseNoticeList(Pkt(0xb206, body), r, why), "notice parse list string past end");
    check::is_true(why.find("subject") != std::string::npos, "notice string past end names the field");
}

void test_notice_parse_list_every_truncation_fails() {
    const std::vector<uint8_t> full = ListBody();
    int accepted = 0;
    for (size_t cut = 0; cut < full.size(); ++cut) {
        silkroad::smc::notice::NoticeListResult r;
        std::string why;
        if (silkroad::smc::notice::ParseNoticeList(Pkt(0xb206, std::vector<uint8_t>(full.begin(), full.begin() + cut)), r, why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0, "notice truncated list bodies accepted");
}

// Retail reads only what the handler consumes: bytes after the last row are ignored.
void test_notice_parse_list_trailing_bytes_accepted() {
    std::vector<uint8_t> body = ListBody();
    body.push_back(0x55);
    silkroad::smc::notice::NoticeListResult r;
    std::string why;
    check::is_true(silkroad::smc::notice::ParseNoticeList(Pkt(0xb206, body), r, why), "notice parse list trailing bytes");
    check::eq_u(static_cast<unsigned>(r.articles.size()), 1, "notice list trailing bytes rows");
    std::vector<uint8_t> failed = {2, 0xaa, 0xbb};
    check::is_true(silkroad::smc::notice::ParseNoticeList(Pkt(0xb206, failed), r, why), "notice parse list result 2 trailing");
}

// The write answers are one byte, 1 = success: body[0] is reported when present, an empty body has no result, and
// edit/delete accept either 0xb208 or 0xb209.
void test_notice_parse_write_results() {
    silkroad::smc::notice::NoticeWriteResult r;
    std::string why;
    check::is_true(silkroad::smc::notice::ParseAddNoticeResult(Pkt(0xb207, {1}), r, why), "notice add result");
    check::is_true(r.has_result && r.result == 1, "notice add result value");
    check::is_true(silkroad::smc::notice::ParseEditNoticeResult(Pkt(0xb209, {0}), r, why), "notice edit result 0xb209");
    check::is_true(r.has_result && r.result == 0, "notice edit result value");
    check::is_true(silkroad::smc::notice::ParseEditNoticeResult(Pkt(0xb208, {7}), r, why), "notice edit accepts 0xb208");
    check::is_true(silkroad::smc::notice::ParseDeleteNoticeResult(Pkt(0xb208, {1}), r, why), "notice delete result 0xb208");
    check::is_true(silkroad::smc::notice::ParseDeleteNoticeResult(Pkt(0xb209, {1}), r, why), "notice delete accepts 0xb209");
    check::is_true(silkroad::smc::notice::ParseDeleteNoticeResult(Pkt(0xb209, {}), r, why), "notice delete empty body");
    check::is_true(!r.has_result, "notice empty body has no result");
    check::is_true(silkroad::smc::notice::ParseAddNoticeResult(Pkt(0xb207, {1, 2, 3}), r, why), "notice add result trailing bytes");
    check::eq_u(r.result, 1, "notice add result first byte");
}

void test_notice_list_reports_a_dead_link() {
    silkroad::smc::notice::RegisterNoticeVerbs();   // smc's main does this; tests.exe has no main
    struct DeadTransport : silkroad::net::ByteTransport {
        bool SendAll(const uint8_t *, int) override { return true; }
        bool RecvAll(uint8_t *, int) override { return false; }
        bool WaitReadable(int) override { return true; }   // readable, then the read fails
        void Close() override {}
    };
    silkroad::smc::SetSessionOpener([](const std::string &, unsigned, const std::string &, const std::string &,
                             std::ostream &, const std::function<int(silkroad::smc::Link &)> &body) {
        DeadTransport transport;
        silkroad::smc::Link::Options options;
        options.security_handshake = false;
        silkroad::smc::Link link(transport, options);
        return body(link);
    });
    SetEnv("SMC_TEST_PASS", "pw");
    std::vector<std::string> words = {"smc", "--gm", "127.0.0.1:1", "--user", "op", "--pass-env",
                                      "SMC_TEST_PASS", "notice", "list"};
    std::vector<char *> argv;
    for (auto &w : words) argv.push_back(w.data());
    std::ostringstream out;
    const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
    silkroad::smc::SetSessionOpener(nullptr);
    check::eq_u(static_cast<unsigned>(rc), 1, "notice list dead link exit");
    check::is_true(out.str().find("the session is closed") != std::string::npos, "notice list dead link message");
}

// A write the server answered with anything but 1 failed: the verb must say so and exit 1 (it used to exit 0).
void test_notice_write_failure_exits_1() {
    silkroad::smc::notice::RegisterNoticeVerbs();
    struct Scripted : silkroad::net::ByteTransport {
        std::vector<uint8_t> rx;
        size_t at = 0;
        bool SendAll(const uint8_t *, int) override { return true; }
        bool RecvAll(uint8_t *d, int n) override {
            if (rx.size() - at < static_cast<size_t>(n)) return false;
            for (int i = 0; i < n; ++i) d[i] = rx[at++];
            return true;
        }
        bool WaitReadable(int) override { return at < rx.size(); }
        void Close() override {}
    };
    static Scripted t;
    silkroad::smc::SetSessionOpener([](const std::string &, unsigned, const std::string &, const std::string &,
                             std::ostream &, const std::function<int(silkroad::smc::Link &)> &body) {
        silkroad::smc::Link::Options options;
        options.security_handshake = false;
        silkroad::smc::Link link(t, options);
        return body(link);
    });
    SetEnv("SMC_TEST_PASS", "pw");
    auto run = [&](const std::vector<std::string> &rest, uint16_t op, uint8_t result, std::string &text) {
        t.rx.clear();
        t.at = 0;
        const std::vector<uint8_t> frame = Pkt(op, {result}).Frame(nullptr, false);
        t.rx.insert(t.rx.end(), frame.begin(), frame.end());
        std::vector<std::string> words = {"smc", "--gm", "127.0.0.1:1", "--user", "op", "--pass-env", "SMC_TEST_PASS"};
        words.insert(words.end(), rest.begin(), rest.end());
        std::vector<char *> argv;
        for (auto &w : words) argv.push_back(w.data());
        std::ostringstream out;
        const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
        text = out.str();
        return rc;
    };
    std::string text;
    check::eq_u(static_cast<unsigned>(run({"notice", "add", "0", "s", "t", "--yes"}, 0xb207, 2, text)), 1, "notice add failed exit");
    check::is_true(text.find("failed") != std::string::npos, "notice add failed text");
    check::eq_u(static_cast<unsigned>(run({"notice", "delete", "7", "--yes"}, 0xb208, 0, text)), 1, "notice delete failed exit");
    check::eq_u(static_cast<unsigned>(run({"notice", "edit", "7", "s", "t", "--yes"}, 0xb209, 1, text)), 0, "notice edit ok exit");
    silkroad::smc::SetSessionOpener(nullptr);
}

void test_notice_parse_write_results_reject_wrong_opcodes() {
    silkroad::smc::notice::NoticeWriteResult r;
    std::string why;
    check::is_true(!silkroad::smc::notice::ParseAddNoticeResult(Pkt(0xb208, {1}), r, why), "notice add result wrong opcode");
    check::is_true(!silkroad::smc::notice::ParseEditNoticeResult(Pkt(0xb207, {1}), r, why), "notice edit result wrong opcode");
    check::is_true(!silkroad::smc::notice::ParseDeleteNoticeResult(Pkt(0xb206, {1}), r, why), "notice delete result wrong opcode");
}

} // namespace

int run_smc_notice_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_notice_build_add_golden(); done("test_notice_build_add_golden");
    test_notice_build_edit_golden(); done("test_notice_build_edit_golden");
    test_notice_build_delete_golden(); done("test_notice_build_delete_golden");
    test_notice_build_list_golden(); done("test_notice_build_list_golden");
    test_notice_parse_list_golden(); done("test_notice_parse_list_golden");
    test_notice_parse_list_failure_result(); done("test_notice_parse_list_failure_result");
    test_notice_parse_list_wrong_opcode(); done("test_notice_parse_list_wrong_opcode");
    test_notice_parse_list_string_past_end(); done("test_notice_parse_list_string_past_end");
    test_notice_parse_list_every_truncation_fails(); done("test_notice_parse_list_every_truncation_fails");
    test_notice_parse_list_trailing_bytes_accepted(); done("test_notice_parse_list_trailing_bytes_accepted");
    test_notice_parse_write_results(); done("test_notice_parse_write_results");
    test_notice_parse_write_results_reject_wrong_opcodes(); done("test_notice_parse_write_results_reject_wrong_opcodes");
    test_notice_list_reports_a_dead_link(); done("test_notice_list_reports_a_dead_link");
    test_notice_write_failure_exits_1(); done("test_notice_write_failure_exits_1");
    return 0;
}
