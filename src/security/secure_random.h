#pragma once
// Cryptographically-secure randomness for the SRO security handshake (the handshake seeds must be unpredictable).
//
// The Silkroad 0x5000 handshake derives its Blowfish / Diffie-Hellman session-key material -- the DH
// base/prime/private-exponent (g/p/x), the client private exponent (y), the 8-byte handshake key, and the
// count/crc/blowfish seed bytes -- from random values. The reconstruction previously drew these from
// std::rand(): a small LCG that is (a) frequently UNSEEDED (identical output every run) and (b) trivially
// predictable from a handful of outputs. Predictable handshake randomness lets a passive observer
// reconstruct the session key, which makes the transport encryption worthless. A retail-grade,
// independently-replaceable server MUST source key material from the OS CSPRNG.
//
// This replaces the std::rand() SOURCE only. Every value CONSTRAINT stays at the call site (positive odd
// probable-prime g/p generation, g<p ordering, non-zero 0x7fffffff private exponent, and the [1,255]
// seed-byte range), so the wire protocol is byte-for-byte unchanged -- only the entropy quality improves.
// Header-only + `#pragma comment(lib)` so any
// binary that links the handshake auto-links bcrypt.lib with zero per-target build wiring (the same
// BCryptGenRandom + system-preferred-RNG approach already proven in gatewayserver/ibuv.cpp).
//
// On Linux the same function reads getrandom() (falling back to /dev/urandom only when the call is missing); the
// callers and the non-zero/u32 constraint helpers below are identical on both platforms.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN   // keep winsock.h(v1) out of windows.h so this never fights winsock2.h
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")   // auto-link for every TU that includes this (no build.ps1 link edits)
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#endif

namespace dsf {
namespace security {

// Fill out[0..len) from the OS CSPRNG. Returns true on success. BCRYPT_USE_SYSTEM_PREFERRED_RNG needs no
// algorithm handle and does not block; STATUS_SUCCESS == 0.
inline bool SecureRandomBytes(std::uint8_t* out, std::size_t len) {
    if (len == 0) {
        return true;
    }
    if (out == nullptr || len > 0xffffffffull) {
        return false;
    }
#ifdef _WIN32
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(len),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    // getrandom() first; /dev/urandom only when the call is missing (ENOSYS). Any other failure is final.
    std::size_t done = 0;
    bool use_device = false;
    while (done < len) {
        const ssize_t n = ::getrandom(out + done, len - done, 0);
        if (n > 0) {
            done += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && errno == ENOSYS) {
            use_device = true;
            break;
        } else {
            return false;
        }
    }
    if (!use_device) {
        return true;
    }
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    bool ok = true;
    while (done < len) {
        const ssize_t n = ::read(fd, out + done, len - done);
        if (n > 0) {
            done += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            ok = false;
            break;
        }
    }
    ::close(fd);
    return ok;
#endif
}

// Fail-closed refill: a server that cannot obtain OS entropy must NOT proceed with a predictable session
// key. Unreachable on a healthy host (the system-preferred RNG does not fail); the abort is the theoretical
// backstop against a compromised entropy source, matching the codebase's fail-closed discipline (drop the
// process rather than hand out a guessable key).
inline void SecureRandomOrDie(std::uint8_t* out, std::size_t len) {
    if (!SecureRandomBytes(out, len)) {
        std::fprintf(stderr,
                     "FATAL: OS CSPRNG failed -- aborting rather than "
                     "deriving a predictable session key\n");
        std::abort();
    }
}

// A CSPRNG uint32 (LE-assembled from 4 secure bytes). Supplies the raw candidate for the DH g/p
// probable-prime generator and replaces the `(rand()<<16) ^ rand()` pattern for private exponents x/y.
inline std::uint32_t SecureRandomU32() {
    std::uint8_t b[4];
    SecureRandomOrDie(b, sizeof(b));
    return static_cast<std::uint32_t>(b[0]) |
           (static_cast<std::uint32_t>(b[1]) << 8) |
           (static_cast<std::uint32_t>(b[2]) << 16) |
           (static_cast<std::uint32_t>(b[3]) << 24);
}

// A CSPRNG byte in [1,255] (never 0) -- the range the SRO count/crc/handshake seed bytes require. Rejection
// of 0 yields a uniform, UNBIASED [1,255] (vs the old `rand()%0xff + 1`, which had a modulo bias toward 1).
inline std::uint8_t SecureRandomNonZeroByte() {
    std::uint8_t b = 0;
    do {
        SecureRandomOrDie(&b, 1);
    } while (b == 0);
    return b;
}

}  // namespace security
}  // namespace dsf
