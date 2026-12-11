#pragma once

#include <cstdint>

#include "byte_transport.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#else
typedef int SOCKET;
constexpr SOCKET INVALID_SOCKET = -1;
#endif

namespace dsf {
namespace net {

class Connector : public ByteTransport {
public:
    Connector();
    ~Connector() override;

    Connector(const Connector &) = delete;
    Connector &operator=(const Connector &) = delete;

    bool Connect(const char *host, uint16_t port);
    bool SendAll(const uint8_t *data, int len) override;
    bool RecvAll(uint8_t *data, int len) override;
    bool WaitReadable(int timeout_ms) override;
    void Close() override;
    SOCKET socket() const { return socket_; }


    // WHY the last RecvAll returned false. RecvAll collapses every failure into `false`, and a
    // 2026-08-29 capture proved that is not good enough: the clone GameServer reported two cords
    // closed while BOTH TCP connections were open, un-FINed and un-RST until harness teardown
    // (docs/evidence/p0r/gameserver-s1-port15883-2026-08-29). recv() returned <= 0 with no wire
    // event, and cord listeners set kCordReceiveTimeoutMs = 0 so there is no read deadline either.
    // The reason IS the question, so record it rather than discard it.
    //   last_recv_result_ : recv() return -- 0 = orderly shutdown (needs a FIN), -1 = error
    //   last_recv_error_  : WSAGetLastError() at that moment; 0 when result was 0
    //   last_recv_got_    : bytes already received before the failing call
    int last_recv_result() const { return last_recv_result_; }
    int last_recv_error() const { return last_recv_error_; }
    int last_recv_got() const { return last_recv_got_; }
    unsigned long last_recv_thread() const { return last_recv_thread_; }
    unsigned long long last_recv_socket() const { return last_recv_socket_; }

private:
    SOCKET socket_;
    bool wsa_started_;
    int last_recv_result_ = 1;
    int last_recv_error_ = 0;
    int last_recv_got_ = 0;
    unsigned long last_recv_thread_ = 0;
    unsigned long long last_recv_socket_ = 0;
};

} // namespace net
} // namespace dsf
