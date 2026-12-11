#include "smc/multipart.h"

namespace smc {

void Multipart::Reset() {
    announced_ = false;
    inner_ = 0;
    expected_ = 0;
    received_ = 0;
    data_.clear();
}

void Multipart::Abandon() {
    if (announced_ && received_ < expected_) ++discarded_;
    Reset();
}

bool Multipart::Feed(const dsf::Packet &part) {
    if (part.opcode != kOpcode || part.body.empty()) {
        return false;
    }
    if (part.body[0] == 0x01) {
        Abandon();
        if (part.body.size() != 5) {
            return false;
        }
        const size_t count = static_cast<size_t>(part.body[1]) | (static_cast<size_t>(part.body[2]) << 8);
        if (count > kMaxChunks) {
            return false;
        }
        expected_ = count;
        inner_ = static_cast<uint16_t>(part.body[3] | (part.body[4] << 8));
        announced_ = true;
        return true;
    }
    if (part.body[0] != 0x00 || !announced_ || received_ >= expected_) {
        return false;
    }
    if (data_.size() + (part.body.size() - 1) > kMaxBytes) {
        Abandon();
        return false;
    }
    data_.insert(data_.end(), part.body.begin() + 1, part.body.end());
    ++received_;
    return true;
}

dsf::Packet Multipart::Take() {
    dsf::Packet out;
    if (!Complete()) {
        return out;
    }
    out.opcode = inner_;
    out.body = std::move(data_);
    Reset();
    return out;
}

} // namespace smc
