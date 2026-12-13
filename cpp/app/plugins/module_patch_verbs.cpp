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
           "       smc module-patch upload   (not supported yet: the file transfer step is not known)\n";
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

// `module-patch upload`: refused at once. Starting a patch needs the 0x7100 manifest and the framework's file transfer, and no
// retail binary shows the layout of that transfer, so the verb cannot finish a patch. Sending only 0x7104 would leave the
// GlobalManager in "patch in progress" and refuse every other console. Nothing is sent.
int RunUpload(Link &, const std::vector<std::string> &args, std::ostream &out) {
    return Fail(out, HasFlag(args, "--json"), nullptr, nullptr,
                "not supported yet: the file transfer step is not known (nothing was sent)", 1);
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