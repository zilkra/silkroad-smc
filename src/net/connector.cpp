#include "connector.h"

#include "logging.h"
#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <cstdio>

namespace dsf {
namespace net {

namespace {

unsigned long CurrentThreadId() {
#ifdef _WIN32
    return static_cast<unsigned long>(GetCurrentThreadId());
#else
    return static_cast<unsigned long>(::pthread_self());
#endif
}

} // namespace

Connector::Connector()
    : socket_(INVALID_SOCKET),
      wsa_started_(false) {
#ifdef _WIN32
    WSADATA wsa = {};
    wsa_started_ = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#else
    wsa_started_ = true;
#endif
}

Connector::~Connector() {
    Close();
#ifdef _WIN32
    if (wsa_started_) {
        WSACleanup();
    }
#endif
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
#ifdef _WIN32
        if (connect(socket_, address->ai_addr,
                    static_cast<int>(address->ai_addrlen)) == 0) {
            connected = true;
            break;
        }
        closesocket(socket_);
#else
        int rc;
        do {
            rc = connect(socket_, address->ai_addr, address->ai_addrlen);
        } while (rc != 0 && errno == EINTR);
        if (rc == 0) {
            connected = true;
            break;
        }
        ::close(socket_);
#endif
        socket_ = INVALID_SOCKET;
    }

    freeaddrinfo(result);
    return connected;
}

bool Connector::SendAll(const uint8_t *data, int len) {
    int sent = 0;
    while (sent < len) {
#ifdef _WIN32
        const int result =
            send(socket_, reinterpret_cast<const char *>(data + sent),
                 len - sent, 0);
#else
        const int result = static_cast<int>(
            ::send(socket_, data + sent, static_cast<size_t>(len - sent), MSG_NOSIGNAL));
        if (result < 0 && errno == EINTR) {
            continue;
        }
#endif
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
#ifdef _WIN32
        const int result =
            recv(socket_, reinterpret_cast<char *>(data + received),
                 len - received, 0);
#else
        const int result = static_cast<int>(
            ::recv(socket_, data + received, static_cast<size_t>(len - received), 0));
        if (result < 0 && errno == EINTR) {
            continue;
        }
#endif
        if (result <= 0) {
            // Record WHY before unwinding -- see connector.h. RecvAll used to discard this, which
            // is why six GameServer S1 attempts could not name the cause of a reported cord close.
            last_recv_result_ = result;
#ifdef _WIN32
            last_recv_error_ = (result < 0) ? WSAGetLastError() : 0;
#else
            last_recv_error_ = (result < 0) ? errno : 0;
#endif
            last_recv_got_ = received;
            last_recv_thread_ = static_cast<unsigned long>(CurrentThreadId());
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
#ifdef _WIN32
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(socket_, &readable);
    timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    const int ready = select(static_cast<int>(socket_) + 1, &readable, nullptr, nullptr, &tv);
    return ready != 0;  // 1 = data/FIN pending, SOCKET_ERROR = broken: both end the wait
#else
    pollfd pfd = {};
    pfd.fd = socket_;
    pfd.events = POLLIN;
    int ready;
    do {
        ready = ::poll(&pfd, 1, timeout_ms);
    } while (ready < 0 && errno == EINTR);
    return ready != 0;  // 1 = data/FIN pending, -1 = broken: both end the wait
#endif
}

void Connector::Close() {
    // NAME THE CLOSER. A 2026-08-29 capture proved the cord recv fails with WSAECONNRESET while the
    // wire shows no RST and no FIN for the whole leg (docs/evidence/p0r/gameserver-s1-wsaerr-2026-08-29),
    // which leaves only a LOCAL close out from under a blocked recv. Logging the calling thread here
    // and the owning thread at RecvAll failure lets one run identify which thread does it.
    if (socket_ != INVALID_SOCKET) {
        dsf::Log(dsf::LogCategory::Info, "connector CLOSE sock=%llu by thread=%lu",
                 static_cast<unsigned long long>(socket_),
                 CurrentThreadId());
#ifdef _WIN32
        closesocket(socket_);
#else
        ::close(socket_);
#endif
        socket_ = INVALID_SOCKET;
    }
}

} // namespace net
} // namespace dsf
