#pragma once

#include <cstddef>
#include <cstdint>

namespace dsf {

class Blowfish {
public:
    Blowfish();

    void SetKey(const uint8_t *key, size_t len);
    void EncodeBlock(uint32_t &left, uint32_t &right) const;
    void DecodeBlock(uint32_t &left, uint32_t &right) const;
    void Encode(uint8_t *data, size_t len) const;
    void Decode(uint8_t *data, size_t len) const;

private:
    uint32_t F(uint32_t value) const;

    uint32_t p_[18];
    uint32_t s_[4][256];
};

} // namespace dsf
