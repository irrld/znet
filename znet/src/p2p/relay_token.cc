//
//    Copyright 2026 Metehan Gezer
//
//    Licensed under the Apache License, Version 2.0 (the "License");
//    you may not use this file except in compliance with the License.
//    You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//

#include "znet/p2p/relay_token.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cstring>

namespace znet {
namespace p2p {

namespace {

ZNET_INLINE_CONSTEXPR uint8_t kVersion = 1;
ZNET_INLINE_CONSTEXPR size_t kPairingAt = 2;
ZNET_INLINE_CONSTEXPR size_t kRelayAt = 18;
ZNET_INLINE_CONSTEXPR size_t kExpiresAt = 26;
ZNET_INLINE_CONSTEXPR size_t kLimitAt = 30;
ZNET_INLINE_CONSTEXPR size_t kSideAt = 34;
ZNET_INLINE_CONSTEXPR size_t kMacAt = 35;
ZNET_INLINE_CONSTEXPR size_t kRelayTagSize = kExpiresAt - kRelayAt;
ZNET_INLINE_CONSTEXPR size_t kMacSize = kRelayTokenSize - kMacAt;
ZNET_INLINE_CONSTEXPR size_t kMinSecretSize = 32;

using Digest = std::array<uint8_t, EVP_MAX_MD_SIZE>;

void Write32(uint8_t* out, uint32_t value) {
  for (int i = 0; i < 4; i++) {
    out[i] = static_cast<uint8_t>(value >> (24 - 8 * i));
  }
}

uint32_t Read32(const uint8_t* in) {
  uint32_t value = 0;
  for (int i = 0; i < 4; i++) {
    value = value << 8 | in[i];
  }
  return value;
}

Digest RelayTag(const std::string& relay_id) {
  Digest digest{};
  EVP_Digest(relay_id.data(), relay_id.size(), digest.data(), nullptr,
             EVP_sha256(), nullptr);
  return digest;
}

Digest Mac(const std::vector<uint8_t>& secret, const RelayToken& token) {
  Digest digest{};
  unsigned int size = 0;
  HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
       token.bytes.data(), kMacAt, digest.data(), &size);
  return digest;
}

bool DecodeBase64(const std::string& text, std::vector<uint8_t>& out) {
  if (text.empty() || text.size() % 4 != 0) {
    return false;
  }
  size_t padding = 0;
  while (padding < 2 && text[text.size() - 1 - padding] == '=') {
    padding++;
  }
  out.resize(text.size() / 4 * 3);
  const int size = EVP_DecodeBlock(
      out.data(), reinterpret_cast<const unsigned char*>(text.data()),
      static_cast<int>(text.size()));
  if (size < 0) {
    return false;
  }
  // it counts the padding as bytes
  out.resize(static_cast<size_t>(size) - padding);
  return true;
}

bool ParseId(const std::string& text, uint8_t& out) {
  if (text.empty() || text.size() > 3) {
    return false;
  }
  unsigned int value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10 + static_cast<unsigned int>(c - '0');
  }
  out = static_cast<uint8_t>(value);
  return value <= 255;
}

}  // namespace

uint64_t RelayToken::tag() const {
  uint64_t value = 0;
  for (size_t i = kRelayTokenSize - sizeof(value); i < kRelayTokenSize; i++) {
    value = value << 8 | bytes[i];
  }
  return value;
}

Result RelayKeys::Parse(const std::string& text, RelayKeys& out) {
  RelayKeys parsed;
  size_t start = 0;
  while (start <= text.size()) {
    const size_t end = std::min(text.find(',', start), text.size());
    const std::string part = text.substr(start, end - start);
    start = end + 1;
    const size_t colon = part.find(':');
    Key key;
    if (colon == std::string::npos || !ParseId(part.substr(0, colon), key.id) ||
        !DecodeBase64(part.substr(colon + 1), key.secret) ||
        key.secret.size() < kMinSecretSize) {
      return Result::InvalidArgument;
    }
    for (const Key& other : parsed.keys_) {
      if (other.id == key.id) {
        return Result::InvalidArgument;
      }
    }
    parsed.keys_.push_back(std::move(key));
  }
  out = std::move(parsed);
  return Result::Success;
}

RelayKeys RelayKeys::Random() {
  RelayKeys keys;
  Key key;
  key.id = 1;
  key.secret.resize(kMinSecretSize);
  RAND_bytes(key.secret.data(), static_cast<int>(key.secret.size()));
  keys.keys_.push_back(std::move(key));
  return keys;
}

RelayToken RelayKeys::Sign(const RelayGrant& grant,
                           const std::string& relay_id) const {
  RelayToken token;
  if (keys_.empty()) {
    return token;
  }
  const Key& key = keys_.front();
  uint8_t* out = token.bytes.data();
  out[0] = kVersion;
  out[1] = key.id;
  std::copy(grant.pairing.begin(), grant.pairing.end(), out + kPairingAt);
  std::memcpy(out + kRelayAt, RelayTag(relay_id).data(), kRelayTagSize);
  Write32(out + kExpiresAt, grant.expires);
  Write32(out + kLimitAt, grant.limit_kbps);
  out[kSideAt] = grant.side;
  std::memcpy(out + kMacAt, Mac(key.secret, token).data(), kMacSize);
  return token;
}

RelayPairing RelayKeys::SignPair(const std::string& relay_id,
                                 std::chrono::seconds lifetime,
                                 uint32_t limit_kbps) const {
  RelayPairing pairing;
  RAND_bytes(pairing.id.data(), static_cast<int>(pairing.id.size()));
  const auto expires = std::chrono::system_clock::now() + lifetime;
  RelayGrant grant;
  grant.pairing = pairing.id;
  grant.expires = static_cast<uint32_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          expires.time_since_epoch())
          .count());
  grant.limit_kbps = limit_kbps;
  for (uint8_t side = 0; side < 2; side++) {
    grant.side = side;
    pairing.tokens[side] = Sign(grant, relay_id);
  }
  return pairing;
}

bool RelayKeys::Verify(const RelayToken& token, const std::string& relay_id,
                       std::chrono::system_clock::time_point now,
                       RelayGrant& out) const {
  const uint8_t* in = token.bytes.data();
  if (in[0] != kVersion) {
    return false;
  }
  const auto key = std::find_if(keys_.begin(), keys_.end(),
                                [&](const Key& k) { return k.id == in[1]; });
  // the signature first: nothing else in there means anything without it
  if (key == keys_.end() ||
      CRYPTO_memcmp(in + kMacAt, Mac(key->secret, token).data(), kMacSize) !=
          0) {
    return false;
  }
  RelayGrant grant;
  std::copy(in + kPairingAt, in + kRelayAt, grant.pairing.begin());
  grant.expires = Read32(in + kExpiresAt);
  grant.limit_kbps = Read32(in + kLimitAt);
  grant.side = in[kSideAt];
  const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
                           now.time_since_epoch())
                           .count();
  if (std::memcmp(in + kRelayAt, RelayTag(relay_id).data(), kRelayTagSize) !=
          0 ||
      static_cast<int64_t>(grant.expires) < seconds || grant.side > 1) {
    return false;
  }
  out = grant;
  return true;
}

}  // namespace p2p
}  // namespace znet
