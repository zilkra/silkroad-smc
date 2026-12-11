#include "connector.h"

#include "logging.h"
#include <ws2tcpip.h>

#include <cstdio>

namespace dsf {
namespace net {

Connector::Connector()
    : socket_(INVALID_SOCKET),
      wsa_started_(false) {
    WSADATA wsa = {};
    wsa_started_ = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
}

Connector::~Connector() {
    Close();
    if (wsa_started_) {
        WSACleanup();
    }
}

bool Connector::Connect(const char *host, uint16_t port) {
    if (!wsa_started_) {
        return false;
    }

    char port_string[16];
    std::snprintf(port_string, sizeof(port_string), "%u",
                  static_cast<unsigned>(port));

    addrinfo hints = {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo *result = nullptr;
    if (getaddrinfo(host, port_string, &hints, &result) != 0) {
        return false;
    }

    bool connected = false;
    for (addrinfo *address = result;
         address != nullptr;
         address = address->ai_next) {
        socket_ = ::socket(address->ai_family,
                           address->ai_socktype,
                           address->ai_protocol);
        if (socket_ == INVALID_SOCKET) {
            continue;
        }
        if (connect(socket_, address->ai_addr,
                    static_cast<int>(address->ai_addrlen)) == 0) {
            connected = true;
            break;
        }
        closesocket(socket_);
        socket_ = INVALID_SOCKET;
    }

    freeaddrinfo(result);
    return connected;
}

bool Connector::SendAll(const uint8_t *data, int len) {
    int sent = 0;
    while (sent < len) {
        const int result =
            send(socket_, reinterpret_cast<const char *>(data + sent),
                 len - sent, 0);
        if (result <= 0) {
            return false;
        }
        sent += result;
    }
    return true;
}

bool Connector::RecvAll(uint8_t *data, int len) {
    int received = 0;
    while (received < len) {
        const int result =
            recv(socket_, reinterpret_cast<char *>(data + received),
                 len - received, 0);
        if (result <= 0) {
            // Record WHY before unwinding -- see connector.h. RecvAll used to discard this, which
            // is why six GameServer S1 attempts could not name the cause of a reported cord close.
            last_recv_result_ = result;
            last_recv_error_ = (result < 0) ? WSAGetLastError() : 0;
            last_recv_got_ = received;
            last_recv_thread_ = static_cast<unsigned long>(GetCurrentThreadId());
            last_recv_socket_ = static_cast<unsigned long long>(socket_);
            return false;
        }
        received += result;
    }
    last_recv_result_ = 1;
    last_recv_error_ = 0;
    last_recv_got_ = received;
    return true;
}

bool Connector::WaitReadable(int timeout_ms) {
    if (socket_ == INVALID_SOCKET) {
        return true;  // closed: let the caller's RecvAll fail now
    }
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(socket_, &readable);
    timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    const int ready = select(static_cast<int>(socket_) + 1, &readable, nullptr, nullptr, &tv);
    return ready != 0;  // 1 = data/FIN pending, SOCKET_ERROR = broken: both end the wait
}

void Connector::Close() {
    // NAME THE CLOSER. A 2026-08-29 capture proved the cord recv fails with WSAECONNRESET while the
    // wire shows no RST and no FIN for the whole leg (docs/evidence/p0r/gameserver-s1-wsaerr-2026-08-29),
    // which leaves only a LOCAL close out from under a blocked recv. Logging the calling thread here
    // and the owning thread at RecvAll failure lets one run identify which thread does it.
    if (socket_ != INVALID_SOCKET) {
        dsf::Log(dsf::LogCategory::Info, "connector CLOSE sock=%llu by thread=%lu",
                 static_cast<unsigned long long>(socket_),
                 static_cast<unsigned long>(GetCurrentThreadId()));
        closesocket(socket_);
        socket_ = INVALID_SOCKET;
    }
}

} // namespace net
} // namespace dsf
