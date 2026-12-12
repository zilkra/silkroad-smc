// module_patch: the CLI verbs of this plugin (argument parsing, answer waiting, printing). The wire codec is in module_patch.cpp.

#include "silkroad/smc/plugins/module_patch.h"
#include "plugins/module_patch_verbs.h"

#include "cli.h"
#include "text_safe.h"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <ostream>
#include <utility>

namespace silkroad::smc {

namespace module_patch {

namespace {
// Each string is bounded by the end of its record (the export does not fix a field width).

constexpr int kAnswerTimeoutMs = 10000;           // the CLI's "10 s" answer window

// Pump one frame at a time until `done` or the 10 s window closes. False = timed out or the link died.
template <typename Done>
bool PumpUntil(Link &link, Done done, const size_t *messages = nullptr) {
    const auto limit = std::chrono::milliseconds(kAnswerTimeoutMs);
    auto deadline = std::chrono::steady_clock::now() + limit;
    size_t seen = messages ? *messages : 0;
    while (!done()) {
        if (messages && *messages != seen) {   // the server is still working: start the wait again
            seen = *messages;
            deadline = std::chrono::steady_clock::now() + limit;
        }
        if (std::chrono::steady_clock::now() >= deadline) return false;
        if (!link.Pump(100) && !link.connected()) return false;
    }
    return true;
}

// The verb arguments minus the --json flag (the CLI hands --json in; everything else is positional).
std::vector<std::string> Positional(const std::vector<std::string> &args) {
    std::vector<std::string> out;
    for (const std::string &a : args) {
        if (a != "--json") out.push_back(a);
    }
    return out;
}

void PrintUsage(std::ostream &out) {
    out << "usage: smc module-patch versions [--json]\n"
           "       smc module-patch upload <first-byte-module-key 0-255> <second-byte-menu-choice 0-255> <file> "
           "[--json]\n"
           "         the meaning of the two numbers is not confirmed against a server; the GlobalManager reads\n"
           "         them as content id and module id\n";
}

// Decimal or 0x-prefixed hex, capped at `max`.
bool ParseSmallNumber(const std::string &text, unsigned long max, unsigned long &out) {
    if (text.empty()) return false;
    unsigned base = 10;
    size_t i = 0;
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        i = 2;
    }
    unsigned long value = 0;
    for (; i < text.size(); ++i) {
        const char c = text[i];
        unsigned digit = 0;
        if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') digit = 10u + static_cast<unsigned>(c - 'a');
        else if (base == 16 && c >= 'A' && c <= 'F') digit = 10u + static_cast<unsigned>(c - 'A');
        else return false;
        if (digit >= base || value > (max - digit) / base) return false;
        value = value * base + digit;
    }
    out = value;
    return true;
}

struct TransferEvent {
    uint32_t file_id = 0;
    uint32_t offset = 0;
    uint32_t bytes = 0;
    bool ok = false;
};

// Send `path` from `offset` as 0x1001 file-data frames (at most kPatchFileChunkSize bytes each), the
// console framework's file-transfer framing. The ModulePatch export
// shows the stream going out through FUN_10006af0 but not its wire opcode -- CAPTURE_GATED; this
// follows the framework's established 0x6004 -> 0x1001* -> 0xa004 exchange.
bool ServeFile(Link &link, const std::string &path, uint32_t offset, uint32_t &sent) {
    sent = 0;
    std::ifstream in(path.c_str(), std::ios::binary);
    if (!in.is_open()) return false;
    in.seekg(0, std::ios::end);
    const std::streamoff size = in.tellg();
    if (size < 0 || static_cast<uint64_t>(offset) > static_cast<uint64_t>(size)) return false;
    in.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!in.good()) return false;
    std::vector<uint8_t> chunk(kPatchFileChunkSize);
    while (in) {
        in.read(reinterpret_cast<char *>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        const std::streamsize got = in.gcount();
        if (got <= 0) break;
        silkroad::net::Packet data;
        data.opcode = kOpFileData;
        data.body.assign(chunk.begin(), chunk.begin() + static_cast<size_t>(got));
        if (!link.Send(data)) return false;
        sent += static_cast<uint32_t>(got);
    }
    return true;
}

// `module-patch versions`: 0x7003 -> 0xb003.
int RunVersions(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    if (!Positional(args).empty()) {
        PrintUsage(out);
        return 2;
    }

    ModuleVersionListResult result;
    bool got = false;
    std::string why;
    HandlerScope scope(link);   // the handler below captures this frame
    scope.Add(kOpModuleVersionList);
    link.On(kOpModuleVersionList, [&](const silkroad::net::Packet &pkt) {
        got = true;
        ParseModuleVersionList(pkt, result, why);
    });
    if (!link.Send(BuildModuleVersionListRequest())) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    if (!PumpUntil(link, [&] { return got; })) {
        return Fail(out, json, nullptr, nullptr, "no 0xb003 within 10 s", 1);
    }
    if (!why.empty()) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed 0xb003: ", why), 1);
    }

    if (json) {
        out << "{\"result\":" << static_cast<int>(result.result) << ",\"modules\":[";
        for (size_t i = 0; i < result.modules.size(); ++i) {
            const ModuleVersionRecord &m = result.modules[i];
            if (i != 0) out << ",";
            out << "{\"module\":" << static_cast<int>(m.module_id) << ",\"version\":" << m.version
                << ",\"name\":" << JsonString(m.name) << "}";
        }
        out << "]}\n";
    } else if (result.error()) {
        out << "module version list refused: cannot retrieve module version data (result "
            << static_cast<int>(result.result) << ")\n";
    } else {
        out << "module version list: " << result.modules.size() << " module(s)\n";
        for (const ModuleVersionRecord &m : result.modules) {
            out << "  module " << static_cast<int>(m.module_id) << " version " << m.version << " [" << SafeText(m.name)
                << "]\n";
        }
    }
    return result.error() ? 1 : 0;
}

// `module-patch upload <first-byte-module-key> <second-byte-menu-choice> <file>` (CAPTURE_GATED argument
// meanings): 0x7104 -> 0xb104, then serve every 0x6004 file pull out of `file` (0x1001 chunks + 0xa004),
// following the 0x3101 progress pushes until the terminal 0x3102.
int RunUpload(Link &link, const std::vector<std::string> &args, std::ostream &out) {
    const bool json = HasFlag(args, "--json");
    const std::vector<std::string> pos = Positional(args);
    if (pos.size() != 3) {
        PrintUsage(out);
        return 2;
    }
    unsigned long first_byte = 0, second_byte = 0;
    if (!ParseSmallNumber(pos[0], 255, first_byte) || !ParseSmallNumber(pos[1], 255, second_byte)) {
        return Fail(out, json, nullptr, nullptr, "first-byte-module-key and second-byte-menu-choice must be numbers 0-255", 2);
    }
    const std::string path = pos[2];
    {
        std::ifstream readable(path.c_str(), std::ios::binary);
        if (!readable.is_open()) {
            return Fail(out, json, nullptr, nullptr, Cat("cannot read ", path), 1);
        }
    }

    PreparePatchResult prepare;
    PatchResultPush terminal_result;
    bool prepared = false, terminal = false;
    size_t messages = 0;
    std::string parse_error;
    std::vector<TransferEvent> transfers;
    std::vector<PatchProgressResult> progress;

    HandlerScope scope(link);   // the handlers below capture this frame
    scope.Add(kOpPreparePatchResult);
    scope.Add(kOpPatchProgress);
    scope.Add(kOpPatchResult);
    scope.Add(kOpPatchFileRequest);
    link.On(kOpPreparePatchResult, [&](const silkroad::net::Packet &pkt) {
        std::string why;
        if (!ParsePreparePatchResult(pkt, prepare, why)) {
            parse_error = "0xb104: " + why;
            return;
        }
        prepared = true;
        ++messages;
    });
    link.On(kOpPatchProgress, [&](const silkroad::net::Packet &pkt) {
        PatchProgressResult push;
        std::string why;
        if (!ParsePatchProgress(pkt, push, why)) {
            parse_error = "0x3101: " + why;
            return;
        }
        progress.push_back(push);
        ++messages;
    });
    link.On(kOpPatchResult, [&](const silkroad::net::Packet &pkt) {
        std::string why;
        if (!ParsePatchResult(pkt, terminal_result, why)) {
            parse_error = "0x3102: " + why;
            return;
        }
        terminal = true;
    });
    link.On(kOpPatchFileRequest, [&](const silkroad::net::Packet &pkt) {
        PatchFileRequestResult request;
        std::string why;
        TransferEvent event;
        if (!ParsePatchFileRequest(pkt, request, why)) {
            link.Send(BuildPatchFileAck(kFileAckAbnormal));
            parse_error = "0x6004: " + why;
            transfers.push_back(event);
            return;
        }
        event.file_id = request.file_id;
        event.offset = request.offset;
        // One path was given, so only one file can be served: another file id must not get the same bytes.
        event.ok = (transfers.empty() || transfers[0].file_id == request.file_id) &&
                   ServeFile(link, path, request.offset, event.bytes);
        transfers.push_back(event);
        ++messages;
        // CAPTURE_GATED: retail sends 1 from FUN_10006bd0; whether every served file is acked is unproven.
        if (!link.Send(BuildPatchFileAck(event.ok ? kFileAckServed : kFileAckAbnormal)) && parse_error.empty())
            parse_error = "cannot send 0xa004";
    });

    if (!link.Send(BuildPreparePatchRequest(static_cast<uint8_t>(first_byte), static_cast<uint8_t>(second_byte)))) {
        return Fail(out, json, nullptr, nullptr, "the session is closed", 1);
    }
    const bool finished = PumpUntil(link, [&] {
        return terminal || !parse_error.empty() || (prepared && prepare.failed());
    }, &messages);
    if (!parse_error.empty()) {
        return Fail(out, json, nullptr, nullptr, Cat("malformed answer: ", parse_error), 1);
    }

    const bool patch_failed = prepared && prepare.failed();
    const bool ok = finished && terminal && terminal_result.success();

    if (json) {
        out << "{\"ok\":" << (ok ? "true" : "false") << ",\"prepare\":";
        if (prepared) {
            out << "{\"result\":" << static_cast<int>(prepare.result)
                << ",\"error\":" << static_cast<int>(prepare.error_code)
                << ",\"error_text\":"
                << JsonString(prepare.failed() ? PrepareErrorText(prepare.error_code) : "") << ",\"versions\":[";
            for (size_t i = 0; i < prepare.versions.size(); ++i) {
                const ModuleVersionRecord &v = prepare.versions[i];
                if (i != 0) out << ",";
                out << "{\"module\":" << static_cast<int>(v.module_id) << ",\"version\":" << v.version
                    << ",\"name\":" << JsonString(v.name) << "}";
            }
            out << "],\"files\":[";
            for (size_t i = 0; i < prepare.files.size(); ++i) {
                const PatchFileRecord &f = prepare.files[i];
                if (i != 0) out << ",";
                out << "{\"file\":" << f.file_id << ",\"name\":" << JsonString(f.name)
                    << ",\"directory\":" << JsonString(f.directory) << "}";
            }
            out << "]}";
        } else {
            out << "null";
        }
        out << ",\"transfers\":[";
        for (size_t i = 0; i < transfers.size(); ++i) {
            const TransferEvent &t = transfers[i];
            if (i != 0) out << ",";
            out << "{\"file\":" << t.file_id << ",\"offset\":" << t.offset << ",\"bytes\":" << t.bytes
                << ",\"ok\":" << (t.ok ? "true" : "false") << "}";
        }
        out << "],\"terminal\":";
        if (terminal) {
            out << "{\"status\":" << static_cast<int>(terminal_result.status)
                << ",\"reason\":" << static_cast<int>(terminal_result.reason) << ",\"reason_text\":"
                << JsonString(terminal_result.success() ? "" : PatchReasonText(terminal_result.reason)) << "}";
        } else {
            out << "null";
        }
        out << "}\n";
        return ok ? 0 : 1;
    }

    if (!prepared) {
        out << "prepare patch: no 0xb104 received\n";
    } else if (prepare.failed()) {
        out << "prepare patch failed: " << PrepareErrorText(prepare.error_code) << " (result "
            << static_cast<int>(prepare.result) << ", error " << static_cast<int>(prepare.error_code) << ")\n";
    } else {
        out << "prepare patch: " << prepare.versions.size() << " module version(s), " << prepare.files.size()
            << " file(s)\n";
        for (const ModuleVersionRecord &v : prepare.versions) {
            out << "  module " << static_cast<int>(v.module_id) << " version " << v.version << " [" << SafeText(v.name)
                << "]\n";
        }
        for (const PatchFileRecord &f : prepare.files) {
            out << "  file " << f.file_id << " " << SafeText(f.directory) << "\\" << SafeText(f.name) << "\n";
        }
    }
    for (const TransferEvent &t : transfers) {
        out << "transfer: file " << t.file_id << " from offset " << t.offset << " -> "
            << (t.ok ? "served " : "refused ") << t.bytes << " byte(s)\n";
    }
    for (const PatchProgressResult &push : progress) {
        if ((push.flags & 1) != 0) {
            if (push.relay_phase == 1) out << "relay patch data to DownloadServer: started\n";
            else if (push.relay_phase == 2)
                out << "relay patch data status: " << push.relay_done << " - " << push.relay_total << "\n";
        }
        if ((push.flags & 2) != 0) {
            if (push.db_phase == 1) out << "recording patch data to db: started\n";
            else if (push.db_phase == 2)
                out << "recording patch data status: " << static_cast<int>(push.db_percent) << "%\n";
        }
    }
    if (terminal) {
        if (terminal_result.success()) out << "patch upload complete\n";
        else
            out << "patch failed: " << PatchReasonText(terminal_result.reason) << " (reason "
                << static_cast<int>(terminal_result.reason) << ")\n";
    } else if (!patch_failed) {
        out << "error: no 0x3102 within 10 s\n";
    }
    return ok ? 0 : 1;
}

} // namespace

} // namespace module_patch

void RegisterModulePatchVerbs() {
    Verb versions;
    versions.plugin = "module-patch";
    versions.name = "versions";
    versions.writes = false;
    versions.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return module_patch::RunVersions(link, args, out);
    };
    RegisterVerb(std::move(versions));

    Verb upload;
    upload.plugin = "module-patch";
    upload.name = "upload";
    upload.writes = true;
    upload.run = [](Link &link, const std::vector<std::string> &args, std::ostream &out) {
        return module_patch::RunUpload(link, args, out);
    };
    RegisterVerb(std::move(upload));
}

} // namespace silkroad::smc