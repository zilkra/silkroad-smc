// notice: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in notice.cpp.

#include "silkroad/smc/plugins/notice.h"
#include "plugins/notice_verbs.h"

#include "cli.h"
#include "text_safe.h"

#include <chrono>
#include <cstdio>
#include <ostream>

namespace silkroad::smc::notice {

namespace {

// The retail edit limits: "subject text length must be under 80 bytes" (Notice.dll, the guard
// is `< 0x51`) and "article text length must be under 1024 bytes" (guard `0x400 <`).
constexpr size_t kMaxSubjectBytes = 80;
constexpr size_t kMaxTextBytes = 1024;

constexpr int kAnswerTimeoutMs = 10000;

bool ParseUnsigned(const std::string &s, unsigned long long max, unsigned long long &out) {
    if (s.empty()) return false;
    unsigned long long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<unsigned long long>(c - '0');
        if (v > max) return false;
    }
    out = v;
    return true;
}

std::string Hex16(const uint8_t (&b)[16]) {
    static const char *digits = "0123456789abcdef";
    std::string s;
    for (uint8_t v : b) {
        s.push_back(digits[v >> 4]);
        s.push_back(digits[v & 0x0f]);
    }
    return s;
}

void PrintList(std::ostream &out, const NoticeListResult &r) {
    out << "result: " << static_cast<unsigned>(r.result) << "\n";
    out << "articles: " << r.articles.size() << "\n";
    for (size_t i = 0; i < r.articles.size(); ++i) {
        const NoticeArticle &a = r.articles[i];
        out << "  [" << a.id << "] " << SafeText(a.subject) << "  flag=" << static_cast<unsigned>(a.flag)
            << "  editdate(raw)=" << Hex16(a.edit_date) << "  text=\"" << SafeText(a.text) << "\"\n";
    }
}

void PrintListJson(std::ostream &out, const NoticeListResult &r) {
    out << "{\"opcode\":\"0xb206\",\"result\":" << static_cast<unsigned>(r.result) << ",\"articles\":[";
    for (size_t i = 0; i < r.articles.size(); ++i) {
        if (i) out << ",";
        out << "{\"id\":" << r.articles[i].id << ",\"flag\":" << static_cast<unsigned>(r.articles[i].flag)
            << ",\"subject\":" << JsonString(r.articles[i].subject) << ",\"text\":"
            << JsonString(r.articles[i].text) << ",\"editDate\":\"" << Hex16(r.articles[i].edit_date) << "\"}";
    }
    out << "]}\n";
}

// Build, send, wait for the answer, print. Shared by the three write verbs.
int RunWrite(Link &link, uint16_t answer_opcode, uint16_t alt_opcode, const silkroad::net::Packet &request, const char *verb,
             const std::vector<std::string> &args, std::ostream &out,
             bool (*parse)(const silkroad::net::Packet &, NoticeWriteResult &, std::string &)) {
    silkroad::net::Packet answer;
    bool got = false;
    HandlerScope scope(link);   // the handlers below capture this frame
    scope.Add(answer_opcode);
    scope.Add(alt_opcode);
    auto take = [&](const silkroad::net::Packet &p) {
        if (got) return;
        answer = p;
        got = true;
    };
    link.On(answer_opcode, take);
    if (alt_opcode != answer_opcode) link.On(alt_opcode, take);
    if (!link.Send(request)) {
        return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, "the session is closed", 1);
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kAnswerTimeoutMs);
    while (!got && std::chrono::steady_clock::now() < deadline) {
        if (!link.Pump(50) && !link.connected()) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, "the session is closed", 1);
        }
    }
    if (!got) {
        char code[8];
        std::snprintf(code, sizeof(code), "0x%04x", static_cast<unsigned>(answer_opcode));
        std::string which = code;
        if (alt_opcode != answer_opcode) {
            std::snprintf(code, sizeof(code), "0x%04x", static_cast<unsigned>(alt_opcode));
            which += std::string(" / ") + code;
        }
        return Fail(out, HasFlag(args, "--json"), nullptr, nullptr,
                    Cat("no ", which, " answer within ", kAnswerTimeoutMs / 1000, " s"), 1);
    }
    NoticeWriteResult result;
    std::string why;
    if (!parse(answer, result, why)) {
        return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("unreadable answer: ", why), 1);
    }
    // Retail: one byte, 1 = success (Notice.dll 0x10001730 and the two handlers after it); anything else is a failure.
    if (HasFlag(args, "--json")) {
        out << "{\"opcode\":\"0x" << std::hex << answer.opcode << std::dec << "\",\"ok\":" << (result.ok() ? "true" : "false");
        if (result.has_result) out << ",\"result\":" << static_cast<unsigned>(result.result);
        out << "}\n";
    } else if (result.ok()) {
        out << verb << ": success\n";
    } else if (result.has_result) {
        out << verb << ": failed (result " << static_cast<unsigned>(result.result) << ")\n";
    } else {
        out << verb << ": failed (empty answer)\n";
    }
    return result.ok() ? 0 : 1;
}

} // namespace

void RegisterNoticeVerbs() {
    Verb list;
    list.plugin = "notice";
    list.name = "list";
    list.writes = false;
    list.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        std::vector<std::string> words;
        for (const std::string &a : args) if (a != "--json") words.push_back(a);
        unsigned long long content = 0;
        if (words.size() > 1 || (words.size() == 1 && !ParseUnsigned(words[0], 0xff, content))) {
            out << "usage: notice list [content-id:0-255]\n";
            return 2;
        }
        silkroad::net::Packet answer;
        bool got = false;
        HandlerScope scope(link);   // the handler below captures this frame
        scope.Add(kOpNoticeList);
        link.On(kOpNoticeList, [&](const silkroad::net::Packet &p) {
            if (got) return;
            answer = p;
            got = true;
        });
        if (!link.Send(BuildListNotices(static_cast<uint8_t>(content)))) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, "the session is closed", 1);
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kAnswerTimeoutMs);
        while (!got && std::chrono::steady_clock::now() < deadline) {
            if (!link.Pump(50) && !link.connected()) {
                return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, "the session is closed", 1);
            }
        }
        if (!got) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("no 0xb206 answer within ", (kAnswerTimeoutMs / 1000), " s"), 1);
        }
        NoticeListResult result;
        std::string why;
        if (!ParseNoticeList(answer, result, why)) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("unreadable 0xb206 answer: ", why), 1);
        }
        if (HasFlag(args, "--json")) PrintListJson(out, result);
        else PrintList(out, result);
        return result.result == 2 ? 1 : 0;
    };
    RegisterVerb(std::move(list));

    Verb add;
    add.plugin = "notice";
    add.name = "add";
    add.writes = true;
    add.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        std::vector<std::string> words;
        for (const std::string &a : args) if (a != "--json") words.push_back(a);
        unsigned long long id = 0;
        if (words.size() != 3 || !ParseUnsigned(words[0], 0xff, id)) {
            out << "usage: notice add <content-id:0-255> <subject> <text>\n";
            return 2;
        }
        if (words[1].size() > kMaxSubjectBytes) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("subject text length must be under ", kMaxSubjectBytes, " bytes"), 1);
        }
        if (words[2].size() > kMaxTextBytes) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("article text length must be under ", kMaxTextBytes, " bytes"), 1);
        }
        return RunWrite(link, kOpAddResult, kOpAddResult, BuildAddNotice(static_cast<uint8_t>(id), words[1], words[2]), "notice add",
                        args, out, ParseAddNoticeResult);
    };
    RegisterVerb(std::move(add));

    Verb edit;
    edit.plugin = "notice";
    edit.name = "edit";
    edit.writes = true;
    edit.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        std::vector<std::string> words;
        for (const std::string &a : args) if (a != "--json") words.push_back(a);
        unsigned long long id = 0;
        if (words.size() != 3 || !ParseUnsigned(words[0], 0xffffffffULL, id)) {
            out << "usage: notice edit <id:0-4294967295> <subject> <text>\n";
            return 2;
        }
        if (words[1].size() > kMaxSubjectBytes) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("subject text length must be under ", kMaxSubjectBytes, " bytes"), 1);
        }
        if (words[2].size() > kMaxTextBytes) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("article text length must be under ", kMaxTextBytes, " bytes"), 1);
        }
        return RunWrite(link, kOpEditAnswer, kOpDeleteAnswer, BuildEditNotice(static_cast<uint32_t>(id), words[1], words[2]),
                        "notice edit", args, out, ParseEditNoticeResult);
    };
    RegisterVerb(std::move(edit));

    Verb remove;
    remove.plugin = "notice";
    remove.name = "delete";
    remove.writes = true;
    remove.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        std::vector<std::string> words;
        for (const std::string &a : args) if (a != "--json") words.push_back(a);
        unsigned long long id = 0;
        if (words.size() != 1 || !ParseUnsigned(words[0], 0xffffffffULL, id)) {
            out << "usage: notice delete <id:0-4294967295>\n";
            return 2;
        }
        return RunWrite(link, kOpDeleteAnswer, kOpEditAnswer, BuildDeleteNotice(static_cast<uint32_t>(id)), "notice delete", args,
                        out, ParseDeleteNoticeResult);
    };
    RegisterVerb(std::move(remove));
}

} // namespace silkroad::smc::notice