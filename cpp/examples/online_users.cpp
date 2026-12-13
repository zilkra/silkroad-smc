// Logs in to a GlobalManager and prints how many players are online on each shard.
//
//   SMC_PASS=... online_users 127.0.0.1 15880 operator
#include "silkroad/net/connector.h"
#include "silkroad/smc/link.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>

namespace smc = silkroad::smc;

int main(int argc, char **argv) {
    const char *password = std::getenv("SMC_PASS");
    if (argc != 4 || password == nullptr) {
        std::fprintf(stderr, "usage: online_users <host> <port> <user>   (the password is read from SMC_PASS)\n");
        return 2;
    }

    silkroad::net::Connector connection;
    if (!connection.Connect(argv[1], static_cast<uint16_t>(std::atoi(argv[2])))) {
        std::fprintf(stderr, "cannot connect\n");
        return 1;
    }

    smc::Link link(connection);
    if (link.Login(argv[3], password, 10000) != smc::LoginError::None) {
        std::fprintf(stderr, "login failed\n");
        return 1;
    }

    // Register the answer's handler, send the request, then pump until the answer is there.
    bool answered = false;
    smc::UserPoll poll;
    std::string error;
    link.On(smc::kOpUserPoll, [&](const silkroad::net::Packet &packet) {
        answered = true;
        smc::ParseUserPoll(packet, poll, error);
    });
    link.Send(smc::BuildUserPollRequest());

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!answered && link.connected() && std::chrono::steady_clock::now() < deadline) link.Pump(500);

    if (!answered || !error.empty()) {
        std::fprintf(stderr, "%s\n", answered ? error.c_str() : "no answer");
        return 1;
    }
    for (const auto &shard : poll.shards) std::printf("shard %u: %u online\n", unsigned(shard.id), unsigned(shard.users));
    return 0;
}
