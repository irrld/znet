//
//    Copyright 2026 Metehan Gezer
//
//    Licensed under the Apache License, Version 2.0 (the "License");
//    you may not use this file except in compliance with the License.
//    You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
// API stability: experimental (see the wiki, API Stability)

#ifndef ZNET_P2P_RELAY_TOKEN_H_
#define ZNET_P2P_RELAY_TOKEN_H_

#include "znet/compat.h"
#include "znet/types.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace znet {
namespace p2p {

ZNET_INLINE_CONSTEXPR size_t kRelayTokenSize = 51;

/**
 * @brief What a peer shows a relay to take its place in a pairing. Opaque to
 *        the peer: the broker signed it, the relay checks it.
 *
 * On the wire, numbers big endian: version(1), key id(1), pairing(16),
 * relay(8), expiry(4), limit(4), side(1), and the first 16 bytes of the
 * HMAC-SHA256 over all of that. `relay` is the start of the SHA-256 of the
 * relay's id. Brokers in other languages issue these too, so the layout only
 * changes together with the version.
 */
struct RelayToken {
  std::array<uint8_t, kRelayTokenSize> bytes{};

  /** @brief Whether nobody filled it in. A real one starts with its version. */
  ZNET_NODISCARD bool empty() const { return bytes[0] == 0; }

  /** @brief The end of the signature. A relay answers a bind with it, so the
   *         peer can tell which of its binds went through. */
  ZNET_NODISCARD uint64_t tag() const;

  bool operator==(const RelayToken& other) const {
    return bytes == other.bytes;
  }
  bool operator!=(const RelayToken& other) const { return !(*this == other); }
};

/** @brief Names a pairing. Both sides' tokens carry the same one. */
using RelayPairingId = std::array<uint8_t, 16>;

/** @brief One pairing as a broker hands it out: `tokens[0]` to one peer,
 *         `tokens[1]` to the other. */
struct RelayPairing {
  RelayPairingId id{};
  std::array<RelayToken, 2> tokens;
};

/** @brief What a token allows. */
struct RelayGrant {
  RelayPairingId pairing{};
  /** @brief Unix seconds until which it may be used to bind. A pairing that
   *         formed in time outlives it. */
  uint32_t expires = 0;
  /** @brief Kilobits per second for the pairing, zero for no limit. */
  uint32_t limit_kbps = 0;
  /** @brief Zero or one. Each side has a token of its own, so nobody takes
   *         both places with a single one. */
  uint8_t side = 0;
};

/**
 * @brief The secrets a broker signs relay tokens with, shared with its relays.
 *
 * The first one signs, all of them verify. To rotate, put the new one in front
 * everywhere, and drop the old one once its last tokens have expired.
 */
class RelayKeys {
 public:
  /** @brief Reads `id:base64,id:base64`, ids 0 to 255, at least 32 bytes each.
   *         InvalidArgument leaves `out` alone. */
  static Result Parse(const std::string& text, RelayKeys& out);

  /** @brief A single random key, for a broker and a relay in one process. */
  static RelayKeys Random();

  ZNET_NODISCARD bool empty() const { return keys_.empty(); }

  /** @brief Signs one token for the relay with that id. */
  ZNET_NODISCARD RelayToken Sign(const RelayGrant& grant,
                                 const std::string& relay_id) const;

  /** @brief Signs both sides of a new pairing. */
  ZNET_NODISCARD RelayPairing SignPair(const std::string& relay_id,
                                       std::chrono::seconds lifetime,
                                       uint32_t limit_kbps = 0) const;

  /** @brief Whether the token is genuine, for this relay and still good at
   *         `now`. Fills in `out` if so. */
  ZNET_NODISCARD bool Verify(const RelayToken& token,
                             const std::string& relay_id,
                             std::chrono::system_clock::time_point now,
                             RelayGrant& out) const;

 private:
  struct Key {
    uint8_t id = 0;
    std::vector<uint8_t> secret;
  };

  std::vector<Key> keys_;
};

}  // namespace p2p
}  // namespace znet

#endif  // ZNET_P2P_RELAY_TOKEN_H_
