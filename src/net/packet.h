#pragma once

#include "sro_security.h"

#include <cstdint>
#include <vector>

namespace dsf {

struct Packet {
    uint16_t opcode = 0;
    std::vector<uint8_t> body;
    // The frame's transport security bytes as received (header [count][crc]).
    // Populated by Parse/ParseEncrypted; 0 for locally-built packets. The Agent
    // needs the CLIENT's count byte to TRANSPARENTLY RELAY a client frame to the
    // GameServer: the GameServer validates the relayed frame against a mirror of
    // the CLIENT's count generator, so the forward must carry the client's own
    // count (NOT a freshly-generated peer-cord count). [binary] AgentServer
    // FUN_00401d00 reuses the received packet buffer; the framework skip-gate
    // (sec+0x13c->+0x14==1) leaves frame[4]/[5] un-restamped for relayed frames.
    uint8_t count = 0;
    uint8_t crc = 0;
    // true when the frame arrived with the size-field 0x8000 flag set -- a
    // client-"encrypted" secure packet (e.g. item-use 0x704c). ParseEncrypted
    // decrypts the body to PLAINTEXT, but the Agent must RE-ASSERT this flag
    // when relaying the frame to the GameServer: the GS's per-frame security
    // mirror keys off it, and stripping it desyncs the game cord -> the
    // character corrupts to "dead" (mob corpses stop despawning, movement
    // freezes). [live] retail_working.pcapng @295: the agent->GS 0x704c frame
    // is size=0x8007 with a PLAINTEXT body (14ed08+cuid, NOT re-encrypted);
    // every other relayed 0x7xxx frame is plaintext with no flag. Default false
    // so locally-built and plaintext frames relay unflagged as before.
    bool encrypted = false;

    static Packet Parse(const std::vector<uint8_t> &frame);
    static Packet ParseEncrypted(const std::vector<uint8_t> &frame,
                                 const SroSecurity &security);
    // parse a 0x8000 PADDED frame whose contents are PLAINTEXT (the Agent->GameServer
    // relay of item-use 0x704c; see the `encrypted` note above). Layout: [size u16 | 0x8000][opcode u16][count u8]
    // [crc u8][body: size&0x7fff][zero pad to 8]. Returns an empty Packet on a short/inconsistent frame.
    static Packet ParseSecureRelay(const std::vector<uint8_t> &frame);
    std::vector<uint8_t> Frame(SroSecurity *security = nullptr, bool encrypted = false) const;
    std::vector<uint8_t> Frame(SroSecurity &security, bool encrypted) const;
    std::vector<uint8_t> FrameEncrypted(SroSecurity &security,
                                        uint8_t count,
                                        uint8_t crc) const;
};

} // namespace dsf
