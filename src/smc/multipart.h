#pragma once

#include "packet.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace smc {

// Reassembles the "massive" message the GlobalManager uses for anything bigger than one frame
// (and for several small replies): a 0x600D announce [01][chunk_count u16][inner opcode u16]
// followed by chunk_count 0x600D data frames [00][bytes...]. Ordinary frames may arrive between
// the parts; the owner dispatches those itself and only feeds 0x600D frames here.
// docs/console-session.md (d).
class Multipart {
public:
    static constexpr uint16_t kOpcode = 0x600d;
    static constexpr size_t kMaxChunks = 4096;
    static constexpr size_t kMaxBytes = 16u * 1024u * 1024u;

    // true = the frame was a well-formed announce or data part for the current message.
    // false = not a 0x600D frame, a malformed part, or data with no announce (state unchanged,
    // except that a malformed announce discards a half-built message).
    bool Feed(const dsf::Packet &part);

    // true once every announced chunk arrived (immediately for an announce of 0 chunks).
    bool Complete() const { return announced_ && received_ == expected_; }

    // The reassembled inner packet; resets for the next message. Empty Packet if not Complete().
    dsf::Packet Take();

    // Half-built messages thrown away (a new announce mid-message, a malformed announce or an over-cap
    // message while one was in progress). Frames Feed refused are NOT counted here; the owner counts those.
    size_t discarded() const { return discarded_; }

private:
    void Reset();
    void Abandon();   // Reset, counting a half-built message

    bool announced_ = false;
    uint16_t inner_ = 0;
    size_t expected_ = 0;
    size_t received_ = 0;
    size_t discarded_ = 0;
    std::vector<uint8_t> data_;
};

} // namespace smc
