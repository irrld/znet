//
//    Copyright 2026 Metehan Gezer
//
//    Licensed under the Apache License, Version 2.0 (the "License");
//    you may not use this file except in compliance with the License.
//    You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//

#include "znet/p2p/traversal_server.h"

#include "znet/admission.h"
#include "znet/backends/zdt/zdt_net.h"
#include "znet/backends/zdt/zdt_wire.h"
#include "znet/detail/socket_ops.h"
#include "znet/detail/sys_win.h"
#include "znet/error.h"
#include "znet/logger.h"
#include "znet/p2p/internal/zdt_punch.h"

#include <algorithm>
#include <cstring>

namespace znet {
namespace p2p {

using namespace backends;
using clock = std::chrono::steady_clock;

namespace {

// bounds how long Stop() and an expiry sweep wait on an idle port; a datagram
// returns at once
constexpr std::chrono::milliseconds kRecvTimeout{50};

const sockaddr* AsSockaddr(const unsigned char* bytes) {
  return reinterpret_cast<const sockaddr*>(bytes);
}

// false when `data` is not a well-formed bind
bool ReadBind(const uint8_t* data, size_t len, RelayToken& out) {
  ZDTOfflineMsg id;
  if (len < kZDTOfflineHeaderSize + kRelayTokenSize ||
      !PeekOfflineHeader(data, len, id) || id != ZDTOfflineMsg::RelayBind) {
    return false;
  }
  std::memcpy(out.bytes.data(), data + kZDTOfflineHeaderSize, kRelayTokenSize);
  return true;
}

// what a limited pairing may send ahead of its rate, and how much more may
// wait for its turn. Both leave room for a few datagrams at any rate.
constexpr double kBurstSeconds = 0.25;
constexpr double kQueueSeconds = 0.25;
constexpr double kMinBurstBytes = 8 * 1024;
constexpr double kMinQueueBytes = 4 * 1024;
// for all pairings together
constexpr size_t kMaxDelayedBytes = 64 * 1024 * 1024;
// how often the loop looks at the queue while there is one
constexpr std::chrono::milliseconds kDelayedTick{1};

clock::duration ToDuration(double seconds) {
  return std::chrono::duration_cast<clock::duration>(
      std::chrono::duration<double>(seconds));
}

}  // namespace

// --- Reflector ---------------------------------------------------------------

Reflector::Reflector(const ReflectorConfig& config) {
  ServerOptions throttle;
  throttle.max_attempts_per_source = config.max_probes_per_source;
  throttle.attempt_window = config.probe_window;
  throttle_ = std::make_unique<AdmissionControl>(throttle);
}

Reflector::~Reflector() = default;

ReflectorMetrics Reflector::metrics() const {
#if ZNET_ENABLE_METRICS
  std::lock_guard<std::mutex> lock(mutex_);
  return metrics_;
#else
  return {};
#endif
}

void Reflector::OnReflect(UDPSocket& socket, const uint8_t* data, size_t len,
                          const sockaddr* from, SockLen from_len) {
  if (len < kZDTReflectSize) {
    // a short probe would let the answer outweigh the question
    std::lock_guard<std::mutex> lock(mutex_);
    ZNET_METRIC(metrics_.probes_refused++);
    return;
  }
  // the answer names the source, so this path builds the address anyway;
  // the throttle keeps it a low-rate path
  sockaddr_storage copy{};
  std::memcpy(&copy, from, static_cast<size_t>(from_len));
  auto observed = InetAddress::from(reinterpret_cast<sockaddr*>(&copy));
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!observed ||
        throttle_->Admit(*observed) != AdmissionControl::Verdict::Allow) {
      ZNET_METRIC(metrics_.probes_refused++);
      return;
    }
    ZNET_METRIC(metrics_.probes_answered++);
  }
  const uint64_t nonce = ReadBigEndian64(data + kZDTOfflineHeaderSize);
  const Buffer reply = internal::BuildReflected(nonce, *observed);
  socket.SendTo(from, from_len, reply.data(), reply.size());
}

// --- Relay -------------------------------------------------------------------

Relay::Relay(const RelayConfig& config) : config_(config) {
  static_assert(sizeof(sockaddr_storage) <= sizeof(Slot::address),
                "Slot::address must hold a sockaddr_storage");
}

Relay::~Relay() = default;

void Relay::Start() {
  if (config_.keys.empty()) {
    config_.keys = RelayKeys::Random();
  }
  running_.store(true);
}

void Relay::Stop() {
  running_.store(false);
  std::lock_guard<std::mutex> lock(mutex_);
  pairings_.clear();
  channels_by_id_.clear();
  delayed_.clear();
  delayed_bytes_ = 0;
}

Result Relay::Allocate(RelayPairing& out) {
  if (!running_.load()) {
    return Result::AlreadyStopped;
  }
  if (allocation_count() >= config_.max_allocations) {
    return Result::ServerFull;
  }
  out = config_.keys.SignPair(config_.id, config_.token_lifetime);
  return Result::Success;
}

Result Relay::Free(const RelayPairingId& pairing) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = channels_by_id_.find(pairing);
  if (it == channels_by_id_.end()) {
    return Result::PeerNotFound;
  }
  Release(it->second, "freed");
  return Result::Success;
}

uint32_t Relay::Open(const RelayGrant& grant, clock::time_point now) {
  if (pairings_.size() >= config_.max_allocations) {
    return 0;
  }
  // the next free channel; the cap keeps this walk short
  while (pairings_.count(next_channel_) != 0) {
    next_channel_ = next_channel_ == kZDTMaxRelayChannel ? 1 : next_channel_ + 1;
  }
  const uint32_t channel = next_channel_;
  next_channel_ = next_channel_ == kZDTMaxRelayChannel ? 1 : next_channel_ + 1;
  Pairing pairing;
  pairing.id = grant.pairing;
  pairing.created = now;
  pairing.last_traffic = now;
  uint32_t limit = grant.limit_kbps;
  if (config_.max_kbps_per_pairing != 0 &&
      (limit == 0 || limit > config_.max_kbps_per_pairing)) {
    limit = config_.max_kbps_per_pairing;
  }
  pairing.bytes_per_second = limit * 1000.0 / 8;
  pairing.paid_until = now;
  channels_by_id_[pairing.id] = channel;
  pairings_[channel] = pairing;
  ZNET_METRIC(metrics_.allocations_total++);
  ZNET_LOG_DEBUG("Relay: opened channel {}, limit {} kbit/s", channel, limit);
  return channel;
}

bool Relay::Schedule(Pairing& pairing, size_t len, clock::time_point now,
                     clock::time_point& due) {
  due = now;
  const double rate = pairing.bytes_per_second;
  if (rate == 0) {
    return true;
  }
  const auto burst = ToDuration(std::max(kBurstSeconds, kMinBurstBytes / rate));
  const auto queue = ToDuration(std::max(kQueueSeconds, kMinQueueBytes / rate));
  const auto paid = std::max(pairing.paid_until, now) +
                    ToDuration(static_cast<double>(len) / rate);
  due = std::max(now, paid - burst);
  if (due - now > queue) {
    return false;
  }
  pairing.paid_until = paid;
  return true;
}

void Relay::SendDelayed(UDPSocket& socket, clock::time_point now) {
  while (!delayed_.empty() && delayed_.begin()->first <= now) {
    const Delayed& next = delayed_.begin()->second;
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = pairings_.find(next.channel);
    if (it != pairings_.end() && it->second.id == next.pairing) {
      const Slot& to = it->second.slots[next.to];
      socket.SendTo(AsSockaddr(to.address), to.length, next.data.data(),
                    next.data.size());
      ZNET_METRIC(metrics_.datagrams_relayed++);
      ZNET_METRIC(metrics_.bytes_relayed += next.data.size());
    }
    delayed_bytes_ -= next.data.size();
    delayed_.erase(delayed_.begin());
  }
}

void Relay::Release(uint32_t channel, const char* why) {
  auto it = pairings_.find(channel);
  ZNET_LOG_DEBUG("Relay: channel {} released ({})", channel, why);
  channels_by_id_.erase(it->second.id);
  pairings_.erase(it);
  ZNET_METRIC(metrics_.allocations_expired++);
}

size_t Relay::allocation_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return pairings_.size();
}

RelayMetrics Relay::metrics() const {
#if ZNET_ENABLE_METRICS
  std::lock_guard<std::mutex> lock(mutex_);
  RelayMetrics out = metrics_;
  out.allocations_active = pairings_.size();
  return out;
#else
  return {};
#endif
}

void Relay::OnForward(UDPSocket& socket, uint32_t channel, uint8_t* data,
                      size_t len, const sockaddr* from, clock::time_point now) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = pairings_.find(channel);
  if (it == pairings_.end()) {
    ZNET_METRIC(metrics_.datagrams_dropped++);
    return;
  }
  Pairing& pairing = it->second;
  int slot = -1;
  for (int i = 0; i < 2; i++) {
    if (pairing.slots[i].length != 0 &&
        SameEndpoint(AsSockaddr(pairing.slots[i].address), from)) {
      slot = i;
      break;
    }
  }
  if (slot < 0) {
    ZNET_METRIC(metrics_.datagrams_dropped++);
    return;  // a source that did not bind this pairing gets nothing through
  }
  const Slot& other = pairing.slots[1 - slot];
  if (other.length == 0) {
    ZNET_METRIC(metrics_.datagrams_dropped++);
    return;  // nowhere to go yet; the punch resends
  }
  pairing.last_traffic = now;
  clock::time_point due;
  if (!Schedule(pairing, len, now, due) ||
      (due > now && delayed_bytes_ + len > kMaxDelayedBytes)) {
    ZNET_METRIC(metrics_.datagrams_limited++);
    return;
  }
  if (due > now) {
    Delayed delayed;
    delayed.channel = channel;
    delayed.pairing = pairing.id;
    delayed.to = 1 - slot;
    delayed.data.assign(data, data + len);
    delayed_.emplace(due, std::move(delayed));
    delayed_bytes_ += len;
    return;
  }
  // header and all: the receiving peer routes by it
  socket.SendTo(AsSockaddr(other.address), other.length, data, len);
  ZNET_METRIC(metrics_.datagrams_relayed++);
  ZNET_METRIC(metrics_.bytes_relayed += len);
}

void Relay::OnBind(UDPSocket& socket, const uint8_t* data, size_t len,
                   const sockaddr* from, SockLen from_len,
                   clock::time_point now) {
  RelayToken token;
  RelayGrant grant;
  // the signature is checked outside the lock, so a flood of forged binds only
  // costs this thread
  const bool valid = ReadBind(data, len, token) &&
                     config_.keys.Verify(token, config_.id,
                                         std::chrono::system_clock::now(),
                                         grant);
  std::lock_guard<std::mutex> lock(mutex_);
  if (!valid) {
    ZNET_METRIC(metrics_.binds_refused++);
    return;
  }
  auto known = channels_by_id_.find(grant.pairing);
  const uint32_t channel =
      known != channels_by_id_.end() ? known->second : Open(grant, now);
  if (channel == 0) {
    ZNET_METRIC(metrics_.binds_refused++);
    return;
  }
  Pairing& pairing = pairings_[channel];
  Slot& slot = pairing.slots[grant.side];
  if (slot.length == 0) {
    std::memcpy(slot.address, from, static_cast<size_t>(from_len));
    slot.length = from_len;
    ZNET_METRIC(metrics_.binds_accepted++);
    ZNET_LOG_DEBUG("Relay: channel {} bound side {}", channel, grant.side);
  } else if (!SameEndpoint(AsSockaddr(slot.address), from)) {
    // the side is taken; whoever comes second with its token is not the peer
    ZNET_METRIC(metrics_.binds_refused++);
    return;
  }
  // answered every time, since the last answer may have been lost
  pairing.last_traffic = now;
  const Buffer bound = internal::BuildRelayBound(token, channel);
  socket.SendTo(from, from_len, bound.data(), bound.size());
}

void Relay::OnUnrecognized() {
  std::lock_guard<std::mutex> lock(mutex_);
  ZNET_METRIC(metrics_.datagrams_dropped++);
}

void Relay::Expire(clock::time_point now) {
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto it = pairings_.begin(); it != pairings_.end();) {
    const Pairing& pairing = it->second;
    const bool bound =
        pairing.slots[0].length != 0 && pairing.slots[1].length != 0;
    const bool expired =
        bound ? now - pairing.last_traffic > config_.idle_timeout
              : now - pairing.created > config_.bind_timeout;
    const uint32_t channel = it->first;
    ++it;
    if (expired) {
      Release(channel, bound ? "idle" : "half bound");
    }
  }
}

// --- TraversalServer ---------------------------------------------------------

TraversalServer::TraversalServer(const TraversalServerConfig& config)
    : config_(config) {
  if (config_.enable_reflector) {
    reflector_ = std::make_unique<Reflector>(config_.reflector);
  }
  if (config_.enable_relay) {
    relay_ = std::make_unique<Relay>(config_.relay);
  }
}

TraversalServer::~TraversalServer() {
  Stop();
}

Result TraversalServer::Start() {
  if (running_.load()) {
    return Result::AlreadyListening;
  }
  if (!reflector_ && !relay_) {
    return Result::InvalidArgument;  // a server that does nothing
  }
  auto bind_address = InetAddress::from(config_.bind_address, config_.port);
  if (!bind_address || !bind_address->is_valid() ||
      bind_address->ipv() == InetProtocolVersion::Unix) {
    return Result::InvalidAddress;
  }
  socket_ = std::make_shared<UDPSocket>();
  if (socket_->Open(bind_address->ipv()) != Result::Success) {
    return Result::CannotCreateSocket;
  }
  // blocking with a timeout: the loop has one socket to wait on, so the
  // kernel can park it rather than a poll
  socket_->SetReceiveTimeout(kRecvTimeout);
  if (socket_->Bind(*bind_address) != Result::Success) {
    socket_->Close();
    socket_ = nullptr;
    return Result::CannotBind;
  }
  address_ = socket_->local_address();
  if (relay_) {
    relay_->Start();
  }
  running_.store(true);
  task_.Run([this]() { Loop(); });
  ZNET_LOG_INFO("Traversal server up on {}", address_->readable());
  return Result::Success;
}

void TraversalServer::Stop() {
  if (!running_.exchange(false)) {
    return;
  }
  task_.RequestStop();
  task_.Wait();
  if (relay_) {
    relay_->Stop();
  }
  if (socket_) {
    socket_->Close();
  }
}

void TraversalServer::Loop() {
  uint8_t buffer[ZNET_MAX_BUFFER_SIZE];
  auto last_sweep = clock::now();
  bool ticking = false;
  while (!task_.IsStopRequested()) {
    if (relay_) {
      // before the next datagram is read, so none overtakes one that waited
      relay_->SendDelayed(*socket_, clock::now());
      if (relay_->delayed_.empty() == ticking) {
        ticking = !ticking;
        socket_->SetReceiveTimeout(ticking ? kDelayedTick : kRecvTimeout);
      }
    }
    size_t len = 0;
    sockaddr_storage from{};
    SockLen from_len = 0;
    const RecvResult result =
        socket_->RecvFrom(buffer, sizeof(buffer), len, from, from_len);
    const auto now = clock::now();
    if (result == RecvResult::Received && len != 0) {
      const sockaddr* addr = reinterpret_cast<const sockaddr*>(&from);
      // one classification by the first bytes, then the half that owns it: a
      // relayed datagram carries its channel in front, a bind or a probe an
      // offline header
      uint32_t channel = 0;
      ZDTOfflineMsg id;
      if (ReadRelayHeader(buffer, len, channel)) {
        if (relay_) {
          relay_->OnForward(*socket_, channel, buffer, len, addr, now);
        }
      } else if (PeekOfflineHeader(buffer, len, id) &&
                 id == ZDTOfflineMsg::RelayBind) {
        if (relay_) {
          relay_->OnBind(*socket_, buffer, len, addr, from_len, now);
        }
      } else if (PeekOfflineHeader(buffer, len, id) &&
                 id == ZDTOfflineMsg::Reflect) {
        if (reflector_) {
          reflector_->OnReflect(*socket_, buffer, len, addr, from_len);
        } else if (relay_) {
          relay_->OnUnrecognized();
        }
      } else if (relay_) {
        // the relay is the data sink: anything it cannot place is a drop
        relay_->OnUnrecognized();
      }
    }
    if (relay_ && now - last_sweep >= kRecvTimeout) {
      relay_->Expire(now);
      last_sweep = now;
    }
  }
}

}  // namespace p2p
}  // namespace znet
