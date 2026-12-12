// sr_notice: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in sr_notice.cpp.

#include "silkroad/smc/plugins/sr_notice.h"
#include "plugins/sr_notice_verbs.h"

#include "cli.h"
#include "text_safe.h"

#include <chrono>
#include <cstdio>
#include <ostream>

namespace silkroad::smc::sr_notice {

namespace {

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

} // namespace

void RegisterSrNoticeVerbs() {
    Verb send;
    send.plugin = "sr-notice";
    send.name = "send";
    send.writes = true;
    send.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        std::vector<std::string> words;
        for (const std::string &a : args) if (a != "--json") words.push_back(a);
        unsigned long long body_id = 0;
        if (words.size() != 2 || !ParseUnsigned(words[0], 0xffff, body_id)) {
            out << "usage: sr-notice send <shard-body-id:0-65535> <text>\n"
                << "  one shard per call (retail's \"All\" sends one relayed 0x4004 per shard)\n";
            return 2;
        }
        if (words[1].empty()) {
            out << "error: please type notice text\n";   // SR_Notice.dll
            return 2;
        }
        if (words[1].size() > kMaxNoticeBytes) {
            out << "error: notice is too long : " << kMaxNoticeBytes << " byte limit\n";
            return 2;
        }
        const uint16_t shard = static_cast<uint16_t>(body_id);
        SendNoticeResult result;
        bool got = false;
        HandlerScope scope(link);   // the handler below captures this frame
        scope.Add(kOpSendNoticeResult);
        link.On(kOpSendNoticeResult, [&](const silkroad::net::Packet &p) {
            if (got) return;
            SendNoticeResult candidate;
            std::string why;
            if (!ParseSendNoticeResult(p, candidate, why)) return;
            result = candidate;
            got = true;
        });
        bool unreachable = false;
        scope.Add(kOpShardReply);
        link.On(kOpShardReply, [&](const silkroad::net::Packet &p) {   // {02, u16 body id, u16 inner opcode}: nobody took the relay
            if (p.body.size() >= 5 && p.body[0] == 2 && (p.body[1] | p.body[2] << 8) == shard &&
                (p.body[3] | p.body[4] << 8) == BuildSendNotice("x").opcode) {
                unreachable = true;
            }
        });
        if (!link.SendToShard(shard, BuildSendNotice(words[1]))) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, "the session is closed", 1);
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kAnswerTimeoutMs);
        while (!got && !unreachable && std::chrono::steady_clock::now() < deadline) {
            if (!link.Pump(50) && !link.connected()) {
                return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, "the session is closed", 1);
            }
        }
        if (unreachable) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("no server with the body id ", shard, " is connected"), 1);
        }
        if (!got) {
            return Fail(out, HasFlag(args, "--json"), nullptr, nullptr, Cat("no 0x8004 answer from shard body ", shard, " within ", (kAnswerTimeoutMs / 1000), " s"), 1);
        }
        if (HasFlag(args, "--json")) {
            out << "{\"opcode\":\"0x8004\",\"shardId\":" << result.shard_id
                << ",\"result\":" << static_cast<unsigned>(result.result) << ",\"ok\":"
                << (result.result == 1 ? "true" : "false") << ",\"text\":" << JsonString(result.text) << "}\n";
        } else if (result.result == 1) {
            out << "successfully sent notice [shard " << result.shard_id << "] : " << SafeText(result.text) << "\n";
        } else {
            out << "failed to send notice [shard " << result.shard_id << "] result "
                << static_cast<unsigned>(result.result) << "\n";
        }
        return result.result == 1 ? 0 : 1;
    };
    RegisterVerb(std::move(send));
}

} // namespace silkroad::smc::sr_notice