#include "sro_security.h"

#include "secure_random.h"   // dsf::security::SecureRandomU32 / SecureRandomNonZeroByte (CSPRNG)

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace dsf {
namespace {

constexpr size_t kCrcPolynomialBytes = 256 * sizeof(uint32_t);

const char kCrcPolynomialHex[] =
    "b1d68b96963007772c610eeeba51099919c46d078ff46a7035a563e9a395649e3288db0ea4b8dc791ee9d5e088d9d2972b4cb609bd7cb17e072db8e7911dbf90"
    "6410b71df220b06a4871b1f3de41be8c7dd4da1aebe4dd6d51b5d4f4c785d38356986c13c0a86b647af962fdecc9658a4f5c0114d96c0663633d0ffaf50d088d"
    "c8206e3b5e10694ce44160d5727167a2d1e4033c47d4044bfd850dd26bb50aa5faa8b5356c98b242d6c9bbdb40f9bcace36cd832755cdf45cf0dd6dc593dd1ab"
    "ac30d9263a00de518051d7c81661d0bfb5f4b42123c4b3569995bacf0fa5b7b89eb802280888055fb2d9ecc624e90bb1877c6f2f114c6858ab1d61c13d2d66b6"
    "9041dc760671db01bc20d2982a10d5ef8985b1711fb5b606a5e4bf9f33d4b8e8a2c9077834f9a00f8ea8099618980ee1bb0d6a7f2d3d6d08976c6491015c63e6"
    "f4516b6b62616c1cd83065854e0062f2ed95066c7ba5011bc1f4088257c40ff5c6d9b06350e9b712eab8be8b7c88b9fcdf1ddd62492dda15f37cd38c654cd4fb"
    "5861b24dce51b53a7400bca3e230bbd441a5df4ad795d83d6dc4d1a4fbf4d6d36ae96943fcd96e34468867add0b860da732d0444e51d03335f4c0aaac97c0ddd"
    "3c710550aa41022710100bbe86200cc925b56857b3856f2009d466b99fe461ce0ef9de5e08c9d9292298d0b0b4a857c7173db359810db43e3b5cbdb7ad6cbac0"
    "2083b8edb6b3bf9a0ce2b6039ad2b1743947d5eaaf77d29d1526db048316dc73120b63e3843b64943e6a6d0da85a6a7a0bcf0ee49dff099327ae000ab19e077d"
    "44930ff0d2a2088768f2011efec206695d5762f7cb67658071366c19e7066b6e761bd4fee02bd3895a7ada10cc4add676fdfb9f9f9efbe8e43beb717d58eb060"
    "e8a3d6d67e93d1a1c4c2d83852f2df4ff167bbd16757bca6dd06b53f4b36b248da2b0dd84c1b0aaff64a0336607a0441c3ef60df55df67a8ef8e6e31790e6946"
    "8cb351cb1a8363bca0d26f2536e2685295770ccc03470bbbb91402222f260555be3bb6c5280bbdb2925ab42b046ab35ca7ffd7c231cfd0b58b9ed92c1daede5b"
    "b072649b26f2e3ec9ca36a750a936d02a906099c3f360eeb85680772130700058248bf95147ab8e2ae2bb17b381bb60c9b8ed2920dbed5e5b7efdc7c21dfdb0b"
    "94d2d38642e2d4f1f8b3dd686e83da1fcd16be815b26b9f6e177b06f7747b718e05a0888706a0ff1ca3b06665c0b0111ff9e658f69ae62f8d3ff6b6145cf6c16"
    "78e20aa0eed20dd75483044ec2b30339612667a7f71660d04d476949db776e3e4a6ad1aedc5ad6d9660bdf40f03bd83753aebca9c59ebbde7fcfb247e9ffb530"
    "1cf9bdbd8acdbaca309eb353a6a3bc24053bd0baa306d7cde957de54bf67d9232e7266b3b84a61c4021b385d942b6f2b37becbb4a18eccc31bdf0d5a8ded022d";

static_assert(sizeof(kCrcPolynomialHex) == kCrcPolynomialBytes * 2 + 1,
              "CRC polynomial table hex length mismatch");

uint8_t HexNibble(char ch) {
    if (ch >= '0' && ch <= '9') {
        return static_cast<uint8_t>(ch - '0');
    }
    if (ch >= 'a' && ch <= 'f') {
        return static_cast<uint8_t>(ch - 'a' + 10);
    }
    return 0;
}

uint8_t HexByteAt(const char *hex, size_t offset) {
    const size_t index = offset * 2;
    return static_cast<uint8_t>((HexNibble(hex[index]) << 4) |
                                HexNibble(hex[index + 1]));
}

uint32_t CrcPolynomial(uint8_t seed) {
    const size_t offset = static_cast<size_t>(seed) * sizeof(uint32_t);
    return static_cast<uint32_t>(HexByteAt(kCrcPolynomialHex, offset)) |
           (static_cast<uint32_t>(HexByteAt(kCrcPolynomialHex, offset + 1)) << 8) |
           (static_cast<uint32_t>(HexByteAt(kCrcPolynomialHex, offset + 2)) << 16) |
           (static_cast<uint32_t>(HexByteAt(kCrcPolynomialHex, offset + 3)) << 24);
}

uint32_t CrcTableValue(uint8_t seed, uint8_t value) {
    const uint32_t polynomial = CrcPolynomial(seed);
    uint32_t crc = value;
    for (int bit = 0; bit < 8; ++bit) {
        if ((crc & 1u) != 0) {
            crc = (crc >> 1) ^ polynomial;
        } else {
            crc >>= 1;
        }
    }
    return crc;
}

uint32_t RotateRight1(uint32_t value) {
    return (value >> 1) | ((value & 1u) << 31);
}

uint32_t CountSeedStep(uint32_t seed) {
    for (int round = 0; round < 32; ++round) {
        uint32_t feedback = seed;
        feedback = (feedback >> 2) ^ seed;
        feedback = (feedback >> 2) ^ seed;
        feedback = (feedback >> 1) ^ seed;
        feedback = (feedback >> 1) ^ seed;
        feedback = (feedback >> 1);
        feedback ^= seed;
        seed = (RotateRight1(seed) & 0xfffffffeu) | (feedback & 1u);
    }
    return seed;
}

uint32_t ModPowU32(uint32_t base, uint32_t exp, uint32_t mod) {
    uint64_t result = 1;
    uint64_t factor = base % mod;
    while (exp != 0) {
        if ((exp & 1u) != 0) {
            result = (result * factor) % mod;
        }
        factor = (factor * factor) % mod;
        exp >>= 1;
    }
    return static_cast<uint32_t>(result);
}

bool IsPrimeU32(uint32_t value) {
    static const uint32_t kSmallPrimes[] = {2, 3, 5, 7, 11};
    for (uint32_t prime : kSmallPrimes) {
        if (value == prime) {
            return true;
        }
        if (value < 2 || (value % prime) == 0) {
            return false;
        }
    }

    uint32_t odd_part = value - 1;
    unsigned power_of_two = 0;
    while ((odd_part & 1u) == 0) {
        odd_part >>= 1;
        ++power_of_two;
    }

    // These Miller-Rabin bases deterministically classify every 32-bit integer.
    for (uint32_t base : kSmallPrimes) {
        uint32_t residue = ModPowU32(base, odd_part, value);
        if (residue == 1 || residue == value - 1) {
            continue;
        }

        bool probable_prime = false;
        for (unsigned round = 1; round < power_of_two; ++round) {
            residue = static_cast<uint32_t>(
                (static_cast<uint64_t>(residue) * residue) % value);
            if (residue == value - 1) {
                probable_prime = true;
                break;
            }
        }
        if (!probable_prime) {
            return false;
        }
    }
    return true;
}

uint32_t GenerateHandshakePrime() {
    // Retail masks GUID.Data1 to a positive odd candidate and advances by two
    // until five Fermat rounds accept it (DownloadServer 0x0047df70-0x0047e036).
    // Keep its candidate construction and prime wire invariant; deterministic
    // Miller-Rabin avoids admitting Fermat pseudoprimes while retaining CSPRNG entropy.
    uint32_t candidate = security::SecureRandomU32() & 0x7fffffffu;
    candidate |= 1u;
    if (candidate < 3) {
        candidate = 3;
    }

    while (!IsPrimeU32(candidate)) {
        if (candidate >= 0x7ffffffdu) {
            candidate = 3;
        } else {
            candidate += 2;
        }
    }
    return candidate;
}

void AppendLe32(std::vector<uint8_t> &out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 24));
}

void PackLe32Pair(uint8_t out[8], uint32_t low, uint32_t high) {
    out[0] = static_cast<uint8_t>(low);
    out[1] = static_cast<uint8_t>(low >> 8);
    out[2] = static_cast<uint8_t>(low >> 16);
    out[3] = static_cast<uint8_t>(low >> 24);
    out[4] = static_cast<uint8_t>(high);
    out[5] = static_cast<uint8_t>(high >> 8);
    out[6] = static_cast<uint8_t>(high >> 16);
    out[7] = static_cast<uint8_t>(high >> 24);
}

uint32_t ReadLe32(const uint8_t *bytes) {
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) |
           (static_cast<uint32_t>(bytes[3]) << 24);
}

void ComputeProofKey(uint32_t shared_secret,
                     uint32_t server_public,
                     uint32_t client_public,
                     uint8_t out[8]) {
    PackLe32Pair(out, server_public, client_public);
    SroSecurity::KeyTransform(out, shared_secret, static_cast<uint8_t>(shared_secret & 0x03));
}

} // namespace

SroSecurity::SroSecurity()
    : count_current_(0),
      count_a_(1),
      count_b_(1),
      crc_seed_(1),
      encryption_ready_(false),
      blowfish_(),
      server_state_{},
      client_g_(0),
      client_p_(0),
      client_A_(0),
      client_B_(0),
      client_K_(0),
      client_hs_key_{} {
}

void SroSecurity::InitializeCount(uint32_t count_seed) {
    if (count_seed == 0) {
        count_seed = 0x9abfb3b6u;
    }

    uint8_t bytes[4] = {};
    for (int i = 0; i < 4; ++i) {
        count_seed = CountSeedStep(count_seed);
        bytes[i] = static_cast<uint8_t>(count_seed);
    }

    count_a_ = static_cast<uint8_t>(bytes[0] ^ bytes[1]);
    if (count_a_ == 0) {
        count_a_ = 1;
    }
    count_b_ = static_cast<uint8_t>(bytes[3] ^ bytes[2]);
    if (count_b_ == 0) {
        count_b_ = 1;
    }
    count_current_ = static_cast<uint8_t>(count_a_ ^ count_b_);
}

uint8_t SroSecurity::NextCountByte() {
    uint8_t next = static_cast<uint8_t>((static_cast<uint8_t>(~count_current_) + count_a_) * count_b_);
    next = static_cast<uint8_t>((next >> 4) ^ next);
    count_current_ = next;
    return next;
}

void SroSecurity::InitializeCrc(uint32_t crc_seed) {
    crc_seed_ = static_cast<uint8_t>(crc_seed);
    if (crc_seed_ == 0) {
        crc_seed_ = 1;
    }
}

uint8_t SroSecurity::ComputeCrcByte(const uint8_t *data, size_t len) const {
    if (data == nullptr) {
        return 0;
    }

    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; ++i) {
        const uint8_t index = static_cast<uint8_t>(data[i] ^ crc);
        crc = (crc >> 8) ^ CrcTableValue(crc_seed_, index);
    }

    return static_cast<uint8_t>((crc >> 24) + (crc >> 16) + (crc >> 8) + crc);
}

uint32_t SroSecurity::ModPow(uint32_t base, uint32_t exp, uint32_t mod) {
    if (mod == 0) {
        return 1;
    }

    uint64_t result = 1;
    uint64_t b = base % mod;
    while (exp != 0) {
        if ((exp & 1u) != 0) {
            result = (result * b) % mod;
        }
        b = (b * b) % mod;
        exp >>= 1;
    }
    return static_cast<uint32_t>(result);
}

void SroSecurity::KeyTransform(uint8_t key[8], uint32_t value, uint8_t key_byte) {
    for (int i = 0; i < 8; ++i) {
        const uint8_t add = static_cast<uint8_t>(value >> (8 * (i & 3)));
        key[i] = static_cast<uint8_t>((key[i] + add + key_byte) ^ key[i]);
    }
}

std::vector<uint8_t> SroSecurity::ServerMaterial20(const ServerHandshakeState &st) {
    std::vector<uint8_t> out;
    out.reserve(20);
    for (int i = 0; i < 8; ++i) {
        out.push_back(st.hs_key[i]);
    }
    AppendLe32(out, st.g);
    AppendLe32(out, st.p);
    AppendLe32(out, st.A);
    return out;
}

ServerHandshakeState SroSecurity::GenerateServerHandshake() {
    // Preserve retail's positive probable-prime g/p wire invariant while sourcing
    // all secret material from the OS CSPRNG.
    ServerHandshakeState st = {};
    const uint32_t a = GenerateHandshakePrime();
    uint32_t b;
    do {
        b = GenerateHandshakePrime();
    } while (b == a);

    st.g = (a < b) ? a : b;
    st.p = (a < b) ? b : a;
    do {
        st.x = security::SecureRandomU32() & 0x7fffffffu;
    } while (st.x == 0);

    for (int i = 0; i < 8; ++i) {
        st.hs_key[i] = security::SecureRandomNonZeroByte();
    }
    st.A = ModPow(st.g, st.x, st.p);
    return st;
}

void SroSecurity::BeginServerHandshake(const ServerHandshakeState &st) {
    server_state_ = st;
}

bool SroSecurity::BeginClientHandshakeForTest(const uint8_t *body,
                                              size_t len,
                                              uint32_t forced_y) {
    if (body == nullptr || len < 37 || body[0] != 0x0e) {
        return false;
    }

    const uint32_t count_seed = ReadLe32(body + 9);
    const uint32_t crc_seed = ReadLe32(body + 13);
    for (int i = 0; i < 8; ++i) {
        client_hs_key_[i] = body[17 + i];
    }
    client_g_ = ReadLe32(body + 25);
    client_p_ = ReadLe32(body + 29);
    client_A_ = ReadLe32(body + 33);

    uint32_t y = forced_y;
    if (y == 0) {
        do {
            y = security::SecureRandomU32() & 0x7fffffffu;   // CSPRNG; forced_y stays deterministic for tests
        } while (y == 0);
    }

    client_B_ = ModPow(client_g_, y, client_p_);
    client_K_ = ModPow(client_A_, y, client_p_);
    InitializeCount(count_seed);
    InitializeCrc(crc_seed);
    encryption_ready_ = false;
    return true;
}

bool SroSecurity::BeginClientHandshake(const uint8_t *body, size_t len) {
    return BeginClientHandshakeForTest(body, len, 0);
}

std::vector<uint8_t> SroSecurity::BuildClientResponse() {
    std::vector<uint8_t> out;
    out.reserve(12);
    AppendLe32(out, client_B_);

    uint8_t signature[8] = {};
    ComputeClientSignature(client_K_, client_A_, client_B_,
                           client_hs_key_, signature);
    out.insert(out.end(), signature, signature + sizeof(signature));
    return out;
}

bool SroSecurity::AcceptServerProof(const uint8_t *body, size_t len) {
    if (body == nullptr || len < 8) {
        return false;
    }

    uint8_t expected[8] = {};
    ComputeServerSignature(client_K_, client_A_, client_B_,
                           client_hs_key_, expected);
    for (int i = 0; i < 8; ++i) {
        if (body[i] != expected[i]) {
            return false;
        }
    }

    uint8_t session_key[8] = {};
    DeriveSessionKey(client_K_, client_A_, client_B_,
                     client_hs_key_, session_key);
    blowfish_.SetKey(session_key, sizeof(session_key));
    encryption_ready_ = true;
    return true;
}

void SroSecurity::ComputeClientSignature(uint32_t shared_secret,
                                         uint32_t server_public,
                                         uint32_t client_public,
                                         const uint8_t hs_key[8],
                                         uint8_t out[8]) {
    (void)hs_key;
    uint8_t proof_key[8] = {};
    ComputeProofKey(shared_secret, server_public, client_public, proof_key);

    PackLe32Pair(out, client_public, server_public);
    KeyTransform(out, shared_secret, static_cast<uint8_t>(client_public & 0x07));
    Blowfish proof_cipher;
    proof_cipher.SetKey(proof_key, sizeof(proof_key));
    proof_cipher.Encode(out, 8);
}

void SroSecurity::ComputeServerSignature(uint32_t shared_secret,
                                         uint32_t server_public,
                                         uint32_t client_public,
                                         const uint8_t hs_key[8],
                                         uint8_t out[8]) {
    (void)hs_key;
    uint8_t proof_key[8] = {};
    ComputeProofKey(shared_secret, server_public, client_public, proof_key);

    PackLe32Pair(out, server_public, client_public);
    KeyTransform(out, shared_secret, static_cast<uint8_t>(server_public & 0x07));
    Blowfish proof_cipher;
    proof_cipher.SetKey(proof_key, sizeof(proof_key));
    proof_cipher.Encode(out, 8);
}

void SroSecurity::DeriveSessionKey(uint32_t shared_secret,
                                   uint32_t server_public,
                                   uint32_t client_public,
                                   const uint8_t hs_key[8],
                                   uint8_t out[8]) {
    (void)server_public;
    (void)client_public;
    for (int i = 0; i < 8; ++i) {
        out[i] = hs_key[i];
    }
    KeyTransform(out, shared_secret, 0x03);
}

bool SroSecurity::AcceptClientResponse(const uint8_t body12[12], uint8_t server_sig_out[8]) {
    if (body12 == nullptr || server_sig_out == nullptr) {
        return false;
    }

    const uint32_t client_public = ReadLe32(body12);
    const uint32_t shared_secret = ModPow(client_public, server_state_.x, server_state_.p);

    uint8_t expected_client[8] = {};
    ComputeClientSignature(shared_secret, server_state_.A, client_public,
                           server_state_.hs_key, expected_client);
    for (int i = 0; i < 8; ++i) {
        if (body12[4 + i] != expected_client[i]) {
            return false;
        }
    }

    ComputeServerSignature(shared_secret, server_state_.A, client_public,
                           server_state_.hs_key, server_sig_out);

    uint8_t session_key[8] = {};
    DeriveSessionKey(shared_secret, server_state_.A, client_public,
                     server_state_.hs_key, session_key);
    blowfish_.SetKey(session_key, sizeof(session_key));
    encryption_ready_ = true;
    return true;
}

std::vector<uint8_t> SroSecurity::BuildHandshakeSetup(uint8_t flags,
                                                      uint32_t count_seed,
                                                      uint32_t crc_seed,
                                                      const uint8_t key[8],
                                                      const uint8_t *server_material,
                                                      size_t server_material_len) {
    std::vector<uint8_t> body;
    body.reserve(37);
    body.push_back(flags);

    if ((flags & 0x02) != 0) {
        for (size_t i = 0; i < 8; ++i) {
            body.push_back(key != nullptr ? key[i] : 0);
        }
    }
    if ((flags & 0x04) != 0) {
        AppendLe32(body, count_seed);
        AppendLe32(body, crc_seed);
    }
    if ((flags & 0x08) != 0) {
        for (size_t i = 0; i < 20; ++i) {
            body.push_back((server_material != nullptr && i < server_material_len) ? server_material[i] : 0);
        }
    }

    return body;
}

bool SroSecurity::HandleClientResponse(const uint8_t *body, size_t len) {
    if (body == nullptr || len != 12) {
        return false;
    }

    uint8_t key[8] = {};
    const size_t key_len = std::min<size_t>(sizeof(key), len);
    for (size_t i = 0; i < key_len; ++i) {
        key[i] = body[i];
    }
    blowfish_.SetKey(key, sizeof(key));
    encryption_ready_ = true;
    return true;
}

void SroSecurity::SetSessionKey(const uint8_t key[8]) {
    blowfish_.SetKey(key, 8);
    encryption_ready_ = true;
}

bool SroSecurity::encryption_ready() const {
    return encryption_ready_;
}

const Blowfish &SroSecurity::blowfish() const {
    return blowfish_;
}

} // namespace dsf
