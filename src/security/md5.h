#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dsf {

// Returns the lowercase 32-char hex MD5 of the input bytes. The vSRO Gateway
// MD5-hashes the client's plaintext password before calling _CertifyUser, which
// compares it against the MD5 hash stored in TB_User.password (proven against
// the live account DB: MD5("123123123") == f5bb0c8de146c67b44babbf4e6584cc0).
std::string Md5Hex(const uint8_t* data, size_t len);
std::string Md5Hex(const std::string& text);

} // namespace dsf
