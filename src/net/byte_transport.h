#pragma once

#include <cstdint>

namespace dsf {
namespace net {

// The byte pipe a console-side session (smc::Link) talks over. Connector is the production
// implementation; tests supply an in-memory one. Kept to exactly the calls Link needs.
class ByteTransport {
public:
    virtual ~ByteTransport() = default;

    // Send / receive EXACTLY len bytes, blocking. false = the pipe is gone.
    virtual bool SendAll(const uint8_t *data, int len) = 0;
    virtual bool RecvAll(uint8_t *data, int len) = 0;

    // true when at least one byte can be read without blocking, waiting at most timeout_ms.
    // A closed pipe also reports true so the following RecvAll fails promptly.
    virtual bool WaitReadable(int timeout_ms) = 0;

    virtual void Close() = 0;
};

} // namespace net
} // namespace dsf
