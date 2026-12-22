//
//    Copyright 2026 Metehan Gezer
//
//    Licensed under the Apache License, Version 2.0 (the "License");
//    you may not use this file except in compliance with the License.
//    You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//

//
// The traversal server, spoken to by raw UDP sockets: the relay half (binding,
// forwarding by channel, what it refuses, when it frees a pairing) and the
// reflector half, both on the same port.
//

#include "p2p_probes.h"
#include "znet/backends/zdt/zdt_net.h"
#include "znet/backends/zdt/zdt_wire.h"
#include "znet/init.h"
#include "znet/p2p/agent.h"
#include "znet/p2p/internal/zdt_punch.h"
#include "znet/p2p/traversal_server.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <memory>
#include <random>
#include <string>
#include <thread>

using namespace znet;
using namespace znet::backends;
using znet::test::MakeNoteCodec;
using znet::test::NoteCollector;
using znet::test::NotePacket;
using znet::test::PunchOutcome;
using znet::test::WaitUntil;

namespace {

// one raw peer of the traversal server: a loopback UDP socket with a timeout
struct RawPeer {
  UDPSocket socket;
  std::shared_ptr<InetAddress> address;
  uint32_t channel = 0;  // learned by Bind; Send wraps in it once set

  RawPeer() {
    socket.Open(InetProtocolVersion::IPv4);
    socket.Bind(*InetAddress::from("127.0.0.1", 0));
    socket.SetReceiveTimeout(std::chrono::milliseconds(300));
    address = socket.local_address();
  }
  ~RawPeer() { socket.Close(); }

  void SendBare(const InetAddress& to, const Buffer& datagram) {
    socket.SendTo(to, datagram.data(), datagram.size());
  }

  // `bytes` as a relayed datagram, on this peer's channel
  void Send(const InetAddress& to, const std::string& bytes) {
    Buffer payload(Endianness::BigEndian);
    payload.Write(bytes.data(), bytes.size());
    p2p::internal::SendDatagram(socket, to, channel, payload);
  }

  // blocks up to the receive timeout; empty on nothing. A relayed datagram
  // comes back without its header
  std::string Receive() {
    uint8_t buffer[2048];
    size_t len = 0;
    std::shared_ptr<InetAddress> from;
    if (socket.RecvFrom(buffer, sizeof(buffer), len, from) !=
        RecvResult::Received) {
      return {};
    }
    uint32_t seen = 0;
    if (ReadRelayHeader(buffer, len, seen)) {
      EXPECT_EQ(seen, channel) << "forwarded on the channel that was bound";
      return std::string(reinterpret_cast<const char*>(buffer) +
                             kZDTRelayHeaderSize,
                         len - kZDTRelayHeaderSize);
    }
    return std::string(reinterpret_cast<const char*>(buffer), len);
  }

  // true when the relay accepted `token`, naming the channel
  bool Bind(const InetAddress& relay, const p2p::RelayToken& token) {
    SendBare(relay, p2p::internal::BuildRelayBind(token));
    const std::string reply = Receive();
    Buffer in(reply.data(), reply.size(), Endianness::BigEndian);
    ZDTOfflineMsg id;
    if (!ReadOfflineHeader(in, id) || id != ZDTOfflineMsg::RelayBound ||
        in.ReadInt<uint64_t>() != token.tag()) {
      return false;
    }
    channel = in.ReadInt<uint32_t>();
    return channel != 0;
  }
};

struct TraversalFixture {
  p2p::TraversalServerConfig config;
  std::unique_ptr<p2p::TraversalServer> server;

  TraversalFixture() {
    config.bind_address = "127.0.0.1";
    config.port = 0;
  }

  void Start() {
    server.reset(new p2p::TraversalServer(config));
    ASSERT_EQ(server->Start(), Result::Success);
  }

  const InetAddress& At() { return *server->address(); }
  p2p::Relay& relay() { return *server->relay(); }
  p2p::Reflector& reflector() { return *server->reflector(); }
};

}  // namespace

TEST(Relay, ForwardsBetweenTwoBoundPeers) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  EXPECT_NE(allocation.tokens[0], allocation.tokens[1]);
  EXPECT_EQ(fx.relay().allocation_count(), 0u) << "takes no room yet";

  RawPeer a;
  RawPeer b;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  ASSERT_TRUE(b.Bind(fx.At(), allocation.tokens[1]));
  EXPECT_EQ(a.channel, b.channel);

  // opaque bytes both ways; the relay must not care what they are
  a.Send(fx.At(), "from a");
  EXPECT_EQ(b.Receive(), "from a");
  b.Send(fx.At(), "from b");
  EXPECT_EQ(a.Receive(), "from b");

  const p2p::RelayMetrics metrics = fx.relay().metrics();
  EXPECT_EQ(metrics.allocations_active, 1u);
  EXPECT_EQ(metrics.binds_accepted, 2u);
  EXPECT_EQ(metrics.datagrams_relayed, 2u);
  EXPECT_EQ(metrics.bytes_relayed, 2 * (kZDTRelayHeaderSize + 6));
  fx.server->Stop();
}

TEST(Relay, ABindIsAnsweredAgainButNeverForwarded) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);

  RawPeer a;
  RawPeer b;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  ASSERT_TRUE(b.Bind(fx.At(), allocation.tokens[1]));
  // a lost RelayBound is covered by binding again
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  EXPECT_TRUE(b.Receive().empty()) << "a bind must never reach the peer";
  EXPECT_EQ(fx.relay().metrics().datagrams_relayed, 0u);
  fx.server->Stop();
}

TEST(Relay, DropsWhatAnUnboundSourceSends) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);

  RawPeer a;
  RawPeer b;
  RawPeer stranger;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  ASSERT_TRUE(b.Bind(fx.At(), allocation.tokens[1]));
  // knowing the channel is not the same as having bound it
  stranger.channel = a.channel;
  stranger.Send(fx.At(), "injected");
  EXPECT_TRUE(a.Receive().empty());
  EXPECT_TRUE(b.Receive().empty());
  EXPECT_TRUE(WaitUntil(
      [&]() { return fx.relay().metrics().datagrams_dropped >= 1; }, 1000));
  fx.server->Stop();
}

TEST(Relay, DropsAnUnknownChannelAndABareDatagram) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);

  RawPeer a;
  RawPeer b;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  ASSERT_TRUE(b.Bind(fx.At(), allocation.tokens[1]));
  // a channel nobody was given
  const uint32_t bound = a.channel;
  a.channel = bound + 1;
  a.Send(fx.At(), "nowhere");
  EXPECT_TRUE(b.Receive().empty());
  // and no header at all: not a bind, not a probe, so nothing
  a.channel = 0;
  a.Send(fx.At(), "bare");
  EXPECT_TRUE(b.Receive().empty());
  a.channel = bound;
  a.Send(fx.At(), "wrapped");
  EXPECT_EQ(b.Receive(), "wrapped");
  EXPECT_EQ(fx.relay().metrics().datagrams_dropped, 2u);
  EXPECT_EQ(fx.relay().metrics().datagrams_relayed, 1u);
  fx.server->Stop();
}

TEST(Relay, HoldsTrafficUntilTheOtherSideBinds) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);

  RawPeer a;
  RawPeer b;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  a.Send(fx.At(), "early");  // nowhere to go yet
  ASSERT_TRUE(b.Bind(fx.At(), allocation.tokens[1]));
  EXPECT_TRUE(b.Receive().empty()) << "nothing is queued for a late binder";
  a.Send(fx.At(), "late");
  EXPECT_EQ(b.Receive(), "late");
  EXPECT_EQ(fx.relay().metrics().datagrams_dropped, 1u);
  fx.server->Stop();
}

TEST(Relay, RefusesAForgedTokenAndATakenSide) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);

  RawPeer a;
  RawPeer b;
  RawPeer c;
  p2p::RelayToken forged = allocation.tokens[0];
  forged.bytes[34] ^= 1;  // the other side, without a signature for it
  EXPECT_FALSE(c.Bind(fx.At(), forged));
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  ASSERT_TRUE(b.Bind(fx.At(), allocation.tokens[1]));
  EXPECT_FALSE(c.Bind(fx.At(), allocation.tokens[0]))
      << "a stolen token does not push the peer out";
  c.channel = a.channel;
  c.Send(fx.At(), "still not a peer");
  EXPECT_TRUE(a.Receive().empty());
  EXPECT_TRUE(b.Receive().empty());
  EXPECT_EQ(fx.relay().metrics().binds_refused, 2u);
  fx.server->Stop();
}

TEST(Relay, KeepsPairingsOnOnePortApart) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  // three pairings, six peers, one port
  p2p::RelayPairing allocations[3];
  RawPeer a[3];
  RawPeer b[3];
  for (int i = 0; i < 3; i++) {
    ASSERT_EQ(fx.relay().Allocate(allocations[i]), Result::Success);
    ASSERT_TRUE(a[i].Bind(fx.At(), allocations[i].tokens[0]));
    ASSERT_TRUE(b[i].Bind(fx.At(), allocations[i].tokens[1]));
  }
  EXPECT_NE(a[0].channel, a[1].channel);
  EXPECT_NE(a[1].channel, a[2].channel);
  a[0].Send(fx.At(), "zero");
  a[2].Send(fx.At(), "two");
  EXPECT_EQ(b[0].Receive(), "zero");
  EXPECT_TRUE(b[1].Receive().empty());
  EXPECT_EQ(b[2].Receive(), "two");
  // a peer of one pairing cannot speak on another's channel
  a[0].channel = a[1].channel;
  a[0].Send(fx.At(), "crossing");
  EXPECT_TRUE(b[1].Receive().empty());
  EXPECT_EQ(fx.relay().allocation_count(), 3u);
  EXPECT_EQ(fx.relay().metrics().datagrams_dropped, 1u);
  fx.server->Stop();
}

TEST(Relay, FreesAHalfBoundPairing) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.config.relay.bind_timeout = std::chrono::milliseconds(200);
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  // one side alone does not keep it: the pairing never formed
  RawPeer a;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  EXPECT_EQ(fx.relay().allocation_count(), 1u);
  EXPECT_TRUE(WaitUntil([&]() { return fx.relay().allocation_count() == 0; },
                        2000));
  EXPECT_EQ(fx.relay().metrics().allocations_expired, 1u);
  EXPECT_TRUE(a.Bind(fx.At(), allocation.tokens[0]))
      << "the token opens it again while it is good";
  fx.server->Stop();
}

TEST(Relay, FreesAnIdlePairing) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.config.relay.idle_timeout = std::chrono::milliseconds(300);
  fx.config.relay.bind_timeout = std::chrono::milliseconds(5000);
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);

  RawPeer a;
  RawPeer b;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  ASSERT_TRUE(b.Bind(fx.At(), allocation.tokens[1]));
  // traffic keeps it alive
  for (int i = 0; i < 4; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    a.Send(fx.At(), "tick");
    EXPECT_EQ(b.Receive(), "tick");
  }
  EXPECT_EQ(fx.relay().allocation_count(), 1u);
  // silence does not
  EXPECT_TRUE(WaitUntil([&]() { return fx.relay().allocation_count() == 0; },
                        2000));
  fx.server->Stop();
}

TEST(Relay, HonorsTheAllocationCap) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.config.relay.max_allocations = 2;
  fx.Start();
  p2p::RelayPairing pairings[3];
  for (p2p::RelayPairing& pairing : pairings) {
    EXPECT_EQ(fx.relay().Allocate(pairing), Result::Success);
  }
  RawPeer peers[3];
  EXPECT_TRUE(peers[0].Bind(fx.At(), pairings[0].tokens[0]));
  EXPECT_TRUE(peers[1].Bind(fx.At(), pairings[1].tokens[0]));
  EXPECT_FALSE(peers[2].Bind(fx.At(), pairings[2].tokens[0]));
  p2p::RelayPairing late;
  EXPECT_EQ(fx.relay().Allocate(late), Result::ServerFull);
  // the pairings that exist can still be completed
  EXPECT_TRUE(peers[2].Bind(fx.At(), pairings[0].tokens[1]));
  fx.server->Stop();
}

TEST(Relay, FreeReleasesAnAllocationAtOnce) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  RawPeer a;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  // a broker that knows the pairing is over need not wait for the timers
  EXPECT_EQ(fx.relay().Free(allocation.id), Result::Success);
  EXPECT_EQ(fx.relay().allocation_count(), 0u);
  EXPECT_EQ(fx.relay().Free(allocation.id), Result::PeerNotFound);
  EXPECT_EQ(fx.relay().metrics().allocations_expired, 1u);
  fx.server->Stop();
}

TEST(Relay, RefusesToAllocateBeforeStart) {
  ASSERT_EQ(Init(), Result::Success);
  p2p::TraversalServerConfig config;
  p2p::TraversalServer server{config};
  // the relay half exists before Start, but does not hand out tokens that no
  // bound socket could ever reach
  ASSERT_NE(server.relay(), nullptr);
  p2p::RelayPairing allocation;
  EXPECT_EQ(server.relay()->Allocate(allocation), Result::AlreadyStopped);
}

// --- Tokens signed by a broker elsewhere --------------------------------------

namespace {

// 32 bytes of 7 and of 8
const char kKey3[] = "3:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const char kKey4[] = "4:CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=";

p2p::RelayKeys Keys(const std::string& text) {
  p2p::RelayKeys keys;
  EXPECT_EQ(p2p::RelayKeys::Parse(text, keys), Result::Success);
  return keys;
}

// how many of `count` datagrams `from` sends in one go reach `to`
int Flood(RawPeer& from, RawPeer& to, const InetAddress& relay, int count) {
  for (int i = 0; i < count; i++) {
    from.Send(relay, std::string(996, 'x'));
  }
  int received = 0;
  while (!to.Receive().empty()) {
    received++;
  }
  return received;
}

}  // namespace

// the same bytes zmustr checks itself against, so both ends agree
TEST(RelayToken, MatchesTheSharedVector) {
  p2p::RelayGrant grant;
  const std::string pairing = "0123456789abcdef";
  std::copy(pairing.begin(), pairing.end(), grant.pairing.begin());
  grant.expires = 1800000000;
  grant.limit_kbps = 128;
  grant.side = 1;
  const p2p::RelayToken token = Keys(kKey3).Sign(grant, "eu-1");
  std::string hex;
  for (uint8_t byte : token.bytes) {
    char text[3];
    std::snprintf(text, sizeof(text), "%02x", byte);
    hex += text;
  }
  EXPECT_EQ(hex,
            "010330313233343536373839616263646566a8ddeaba6ab6b4b36b49d200000000"
            "8001f152e54c340a343e98356bcc4caf77b0");

  p2p::RelayGrant read;
  const auto before = std::chrono::system_clock::from_time_t(1800000000);
  ASSERT_TRUE(Keys(kKey3).Verify(token, "eu-1", before, read));
  EXPECT_EQ(read.pairing, grant.pairing);
  EXPECT_EQ(read.expires, grant.expires);
  EXPECT_EQ(read.limit_kbps, 128u);
  EXPECT_EQ(read.side, 1);
}

TEST(RelayToken, IsRefusedWhenAnythingIsOff) {
  ASSERT_EQ(Init(), Result::Success);
  const p2p::RelayKeys keys = Keys(kKey3);
  const p2p::RelayToken token =
      keys.SignPair("eu-1", std::chrono::seconds(60)).tokens[0];
  const auto now = std::chrono::system_clock::now();
  p2p::RelayGrant grant;
  ASSERT_TRUE(keys.Verify(token, "eu-1", now, grant));
  EXPECT_FALSE(keys.Verify(token, "eu-2", now, grant)) << "another relay";
  EXPECT_FALSE(keys.Verify(token, "eu-1", now + std::chrono::seconds(62),
                           grant));
  EXPECT_FALSE(Keys(kKey4).Verify(token, "eu-1", now, grant));
  for (size_t i = 0; i < token.bytes.size(); i++) {
    p2p::RelayToken altered = token;
    altered.bytes[i] ^= 0x10;
    EXPECT_FALSE(keys.Verify(altered, "eu-1", now, grant)) << "byte " << i;
  }
  EXPECT_FALSE(keys.Verify(p2p::RelayToken{}, "eu-1", now, grant));
}

TEST(RelayToken, KeysRotate) {
  ASSERT_EQ(Init(), Result::Success);
  const p2p::RelayKeys before = Keys(kKey3);
  const p2p::RelayKeys both = Keys(std::string(kKey4) + "," + kKey3);
  const auto now = std::chrono::system_clock::now();
  const std::chrono::seconds minute(60);
  p2p::RelayGrant grant;
  EXPECT_TRUE(both.Verify(before.SignPair("r", minute).tokens[0], "r", now,
                          grant));
  const p2p::RelayToken fresh = both.SignPair("r", minute).tokens[0];
  EXPECT_EQ(fresh.bytes[1], 4) << "the first key signs";
  EXPECT_FALSE(before.Verify(fresh, "r", now, grant));
}

TEST(RelayToken, BadKeysAreRefused) {
  p2p::RelayKeys keys = Keys(kKey3);
  const std::string long_enough(43, 'A');
  for (const std::string& text :
       {std::string(), std::string("3"), std::string("3:"),
        std::string("3:c2hvcnQ="), "256:" + long_enough + "=",
        "x:" + long_enough + "=", std::string(kKey3) + ",",
        std::string(kKey3) + "," + kKey3, "3:" + long_enough + "!"}) {
    EXPECT_EQ(p2p::RelayKeys::Parse(text, keys), Result::InvalidArgument)
        << text;
  }
  EXPECT_FALSE(keys.empty()) << "a failed parse leaves the old keys";
}

TEST(Relay, OpensPairingsSignedElsewhere) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.config.relay.id = "eu-1";
  fx.config.relay.keys = Keys(kKey3);
  fx.Start();
  const std::chrono::seconds minute(60);

  RawPeer a;
  RawPeer b;
  const p2p::RelayPairing pairing = Keys(kKey3).SignPair("eu-1", minute);
  ASSERT_TRUE(a.Bind(fx.At(), pairing.tokens[0]));
  EXPECT_FALSE(b.Bind(fx.At(), pairing.tokens[0]))
      << "one token never takes both sides";
  ASSERT_TRUE(b.Bind(fx.At(), pairing.tokens[1]));
  a.Send(fx.At(), "hello");
  EXPECT_EQ(b.Receive(), "hello");

  RawPeer c;
  EXPECT_FALSE(
      c.Bind(fx.At(), Keys(kKey3).SignPair("us-1", minute).tokens[0]));
  EXPECT_FALSE(
      c.Bind(fx.At(), Keys(kKey4).SignPair("eu-1", minute).tokens[0]));
  EXPECT_FALSE(c.Bind(
      fx.At(),
      Keys(kKey3).SignPair("eu-1", std::chrono::seconds(-2)).tokens[0]));
  EXPECT_EQ(fx.relay().allocation_count(), 1u);
  EXPECT_EQ(fx.relay().metrics().binds_refused, 4u);
  fx.server->Stop();
}

TEST(Relay, APairingOutlivesItsTokens) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.config.relay.token_lifetime = std::chrono::seconds(1);
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  RawPeer a;
  RawPeer b;
  ASSERT_TRUE(a.Bind(fx.At(), allocation.tokens[0]));
  ASSERT_TRUE(b.Bind(fx.At(), allocation.tokens[1]));
  std::this_thread::sleep_for(std::chrono::milliseconds(2100));
  a.Send(fx.At(), "still here");
  EXPECT_EQ(b.Receive(), "still here");
  fx.server->Stop();
}

TEST(Relay, ABindIsNeverAnsweredWithMore) {
  const p2p::RelayToken token{};
  EXPECT_LE(p2p::internal::BuildRelayBound(token, kZDTMaxRelayChannel).size(),
            p2p::internal::BuildRelayBind(token).size());
}

TEST(Relay, HoldsAPairingToItsLimit) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.config.relay.id = "eu-1";
  fx.config.relay.keys = Keys(kKey3);
  fx.config.relay.max_kbps_per_pairing = 400;
  fx.Start();
  const std::chrono::seconds minute(60);
  // the token's limit, the relay's where the token has none or a higher one
  const uint32_t limits[] = {200, 0, 100000};
  const int most[] = {14, 25, 25};
  for (int i = 0; i < 3; i++) {
    const p2p::RelayPairing pairing =
        Keys(kKey3).SignPair("eu-1", minute, limits[i]);
    RawPeer a;
    RawPeer b;
    ASSERT_TRUE(a.Bind(fx.At(), pairing.tokens[0]));
    ASSERT_TRUE(b.Bind(fx.At(), pairing.tokens[1]));
    const int received = Flood(a, b, fx.At(), 60);
    EXPECT_GE(received, most[i] - 2);
    EXPECT_LE(received, most[i] + 2);
    // reading it ended with 300 ms of silence, which allows a little again
    EXPECT_GT(Flood(b, a, fx.At(), 5), 0) << "both directions share it";
  }
  EXPECT_GT(fx.relay().metrics().datagrams_limited, 60u);
  fx.server->Stop();
}

// --- The reflector ------------------------------------------------------------

namespace {

// the address a Reflected names, or null when `reply` is not one for `nonce`
std::shared_ptr<InetAddress> Reflected(const std::string& reply,
                                       uint64_t nonce) {
  Buffer in(reply.data(), reply.size(), Endianness::BigEndian);
  ZDTOfflineMsg id;
  if (!ReadOfflineHeader(in, id) || id != ZDTOfflineMsg::Reflected) {
    return nullptr;
  }
  if (in.ReadInt<uint64_t>() != nonce) {
    return nullptr;
  }
  return in.ReadInetAddress();
}

}  // namespace

TEST(Reflector, AnswersWithTheObservedAddress) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  ASSERT_TRUE(fx.server->address());
  ASSERT_NE(fx.At().port(), 0);

  RawPeer a;
  const uint64_t nonce = 0x0123456789abcdefULL;
  a.SendBare(fx.At(), p2p::internal::BuildReflect(nonce));
  auto observed = Reflected(a.Receive(), nonce);
  ASSERT_TRUE(observed);
  EXPECT_EQ(observed->readable(), a.address->readable());
  EXPECT_EQ(fx.reflector().metrics().probes_answered, 1u);
  fx.server->Stop();
}

TEST(Reflector, IgnoresAShortProbe) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();

  // the header and nonce without the padding: an answer would be larger
  // than the question, which is the amplification the padding rules out
  RawPeer a;
  Buffer probe = p2p::internal::BuildOffline(ZDTOfflineMsg::Reflect);
  probe.WriteInt<uint64_t>(7);
  ASSERT_LT(probe.size(), kZDTReflectSize);
  a.SendBare(fx.At(), probe);
  EXPECT_TRUE(a.Receive().empty());
  EXPECT_EQ(fx.reflector().metrics().probes_refused, 1u);
  EXPECT_EQ(fx.reflector().metrics().probes_answered, 0u);
  fx.server->Stop();
}

TEST(Reflector, ThrottlesOneSource) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.config.reflector.max_probes_per_source = 3;
  fx.Start();

  RawPeer a;
  int answered = 0;
  for (uint64_t nonce = 1; nonce <= 6; nonce++) {
    a.SendBare(fx.At(), p2p::internal::BuildReflect(nonce));
    if (Reflected(a.Receive(), nonce)) {
      answered++;
    }
  }
  EXPECT_EQ(answered, 3);
  EXPECT_EQ(fx.reflector().metrics().probes_refused, 3u);
  fx.server->Stop();
}

TEST(Reflector, ProbesCannotAmplify) {
  // the padded request is at least as large as any answer it can draw, IPv6
  // included: header, nonce, and a 19-byte address
  Buffer probe = p2p::internal::BuildReflect(1);
  Buffer answer = p2p::internal::BuildReflected(
      1, *InetAddress::from("2001:db8::1", 65535));
  EXPECT_GE(probe.size(), answer.size());
  EXPECT_EQ(probe.size(), kZDTReflectSize);
}

// --- Punching through the relay -----------------------------------------------

namespace {

p2p::Candidate Direct(std::shared_ptr<InetAddress> address) {
  p2p::Candidate candidate;
  candidate.type = p2p::CandidateType::Reflexive;
  candidate.address = std::move(address);
  return candidate;
}

p2p::Candidate Relayed(std::shared_ptr<InetAddress> relay,
                       const p2p::RelayToken& token) {
  p2p::Candidate candidate;
  candidate.type = p2p::CandidateType::Relayed;
  candidate.address = std::move(relay);
  candidate.relay_token = token;
  return candidate;
}

p2p::RelayToken Forged(p2p::RelayToken token) {
  token.bytes.back() ^= 1;
  return token;
}

p2p::PunchOffer OfferOf(std::vector<p2p::Candidate> candidates,
                        uint64_t punch_id, bool is_initiator,
                        std::chrono::milliseconds timeout,
                        std::chrono::milliseconds relay_delay) {
  p2p::PunchOffer offer;
  offer.candidates = std::move(candidates);
  offer.punch_id = punch_id;
  offer.is_initiator = is_initiator;
  offer.timeout = timeout;
  offer.relay_delay = relay_delay;
  return offer;
}

std::shared_ptr<InetAddress> Dead() {
  // TEST-NET-1 space: routable nowhere, so the candidate just goes dark
  return InetAddress::from("203.0.113.1", 9);
}

std::shared_ptr<InetAddress> HostAddr(const p2p::Agent& agent) {
  return InetAddress::from("127.0.0.1", agent.punch_port());
}

p2p::AgentConfig LoopbackAgent() {
  p2p::AgentConfig config;
  config.bind_address = "127.0.0.1";
  return config;
}

// punches both hosts on their offers and waits for both to resolve
void PunchBoth(p2p::Agent& a, p2p::PunchOffer to_b, PunchOutcome& at_a,
               p2p::Agent& b, p2p::PunchOffer to_a, PunchOutcome& at_b) {
  a.Punch(std::move(to_b), at_a.Callback());
  b.Punch(std::move(to_a), at_b.Callback());
  ASSERT_TRUE(WaitUntil([&]() { return at_a.done.load() && at_b.done.load(); },
                        15000));
}

// text no compression makes smaller
std::string Incompressible(size_t size, int seed) {
  std::mt19937 random(static_cast<unsigned int>(seed));
  std::string text(size, ' ');
  for (char& c : text) {
    c = static_cast<char>(random() % 256);
  }
  return text;
}

// sends one note over `from` and waits for it at `to`
void ExchangeNote(const std::shared_ptr<PeerSession>& from,
                  const std::shared_ptr<NoteCollector>& to,
                  const std::string& text) {
  auto note = std::make_shared<NotePacket>();
  note->text = text;
  ASSERT_EQ(from->SendPacket(note), Result::Success);
  ASSERT_TRUE(WaitUntil([&]() { return to->count.load() >= 1; }, 5000));
  std::lock_guard<std::mutex> lock(to->mutex);
  EXPECT_EQ(to->notes.back(), text);
}

}  // namespace

TEST(RelayedPunch, ConnectsThroughTheRelayWhenDirectFails) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  p2p::Agent a{LoopbackAgent()};
  p2p::Agent b{LoopbackAgent()};
  ASSERT_EQ(a.Start(), Result::Success);
  ASSERT_EQ(b.Start(), Result::Success);

  // the direct candidates go nowhere; only the relay can carry this one
  const std::chrono::milliseconds budget(10000);
  const std::chrono::milliseconds relay_delay(200);
  PunchOutcome at_a;
  PunchOutcome at_b;
  const auto started = std::chrono::steady_clock::now();
  const auto relay = fx.server->address();
  PunchBoth(a,
            OfferOf({Direct(Dead()), Relayed(relay, allocation.tokens[0])}, 21,
                    true, budget, relay_delay),
            at_a, b,
            OfferOf({Direct(Dead()), Relayed(relay, allocation.tokens[1])}, 21,
                    false, budget, relay_delay),
            at_b);
  ASSERT_EQ(at_a.result, Result::Success);
  ASSERT_EQ(at_b.result, Result::Success);
  EXPECT_LT(std::chrono::steady_clock::now() - started,
            std::chrono::seconds(5));
  EXPECT_EQ(at_a.Session()->remote_address()->readable(), relay->readable())
      << "a relayed session's peer address is the relay";
  EXPECT_EQ(at_b.Session()->remote_address()->readable(), relay->readable());

  // real traffic both ways, encrypted end to end through a relay that only
  // ever saw ciphertext
  auto to_a = std::make_shared<NoteCollector>();
  auto to_b = std::make_shared<NoteCollector>();
  at_a.Session()->SetCodec(MakeNoteCodec());
  at_a.Session()->SetHandler(to_a);
  at_b.Session()->SetCodec(MakeNoteCodec());
  at_b.Session()->SetHandler(to_b);
  ExchangeNote(at_a.Session(), to_b, "through the relay");
  ExchangeNote(at_b.Session(), to_a, "and back");
  const p2p::RelayMetrics metrics = fx.relay().metrics();
  EXPECT_EQ(metrics.binds_accepted, 2u);
  EXPECT_GT(metrics.datagrams_relayed, 4u);
  a.Stop();
  b.Stop();
  fx.server->Stop();
}

// two relayed sessions on one agent share the relay's address and are told
// apart by channel alone
TEST(RelayedPunch, OneAgentCarriesTwoRelayedPeers) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing to_b;
  p2p::RelayPairing to_c;
  ASSERT_EQ(fx.relay().Allocate(to_b), Result::Success);
  ASSERT_EQ(fx.relay().Allocate(to_c), Result::Success);
  p2p::Agent a{LoopbackAgent()};
  p2p::Agent b{LoopbackAgent()};
  p2p::Agent c{LoopbackAgent()};
  ASSERT_EQ(a.Start(), Result::Success);
  ASSERT_EQ(b.Start(), Result::Success);
  ASSERT_EQ(c.Start(), Result::Success);

  const std::chrono::milliseconds budget(10000);
  const std::chrono::milliseconds relay_delay(0);
  const auto relay = fx.server->address();
  PunchOutcome a_to_b;
  PunchOutcome b_to_a;
  PunchOutcome a_to_c;
  PunchOutcome c_to_a;
  a.Punch(OfferOf({Relayed(relay, to_b.tokens[0])}, 31, true, budget, relay_delay),
          a_to_b.Callback());
  b.Punch(OfferOf({Relayed(relay, to_b.tokens[1])}, 31, false, budget, relay_delay),
          b_to_a.Callback());
  a.Punch(OfferOf({Relayed(relay, to_c.tokens[0])}, 32, true, budget, relay_delay),
          a_to_c.Callback());
  c.Punch(OfferOf({Relayed(relay, to_c.tokens[1])}, 32, false, budget, relay_delay),
          c_to_a.Callback());
  ASSERT_TRUE(WaitUntil(
      [&]() {
        return a_to_b.done.load() && b_to_a.done.load() &&
               a_to_c.done.load() && c_to_a.done.load();
      },
      15000));
  ASSERT_EQ(a_to_b.result, Result::Success);
  ASSERT_EQ(b_to_a.result, Result::Success);
  ASSERT_EQ(a_to_c.result, Result::Success);
  ASSERT_EQ(c_to_a.result, Result::Success);
  EXPECT_NE(a_to_b.Session(), a_to_c.Session());
  EXPECT_EQ(a.session_count(), 2u);

  auto at_b = std::make_shared<NoteCollector>();
  auto at_c = std::make_shared<NoteCollector>();
  a_to_b.Session()->SetCodec(MakeNoteCodec());
  a_to_c.Session()->SetCodec(MakeNoteCodec());
  b_to_a.Session()->SetCodec(MakeNoteCodec());
  b_to_a.Session()->SetHandler(at_b);
  c_to_a.Session()->SetCodec(MakeNoteCodec());
  c_to_a.Session()->SetHandler(at_c);
  ExchangeNote(a_to_b.Session(), at_b, "for b");
  ExchangeNote(a_to_c.Session(), at_c, "for c");
  EXPECT_EQ(at_b->count.load(), 1) << "nothing meant for c reached b";
  EXPECT_EQ(at_c->count.load(), 1);
  a.Stop();
  b.Stop();
  c.Stop();
  fx.server->Stop();
}

TEST(RelayedPunch, DirectWinsWhenItWorks) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  p2p::Agent a{LoopbackAgent()};
  p2p::Agent b{LoopbackAgent()};
  ASSERT_EQ(a.Start(), Result::Success);
  ASSERT_EQ(b.Start(), Result::Success);

  // a relay that could carry it, but a direct path that answers first
  const std::chrono::milliseconds budget(10000);
  const std::chrono::milliseconds relay_delay(0);
  const auto relay = fx.server->address();
  PunchOutcome at_a;
  PunchOutcome at_b;
  PunchBoth(a,
            OfferOf({Direct(HostAddr(b)), Relayed(relay, allocation.tokens[0])},
                    22, true, budget, relay_delay),
            at_a, b,
            OfferOf({Direct(HostAddr(a)), Relayed(relay, allocation.tokens[1])},
                    22, false, budget, relay_delay),
            at_b);
  ASSERT_EQ(at_a.result, Result::Success);
  ASSERT_EQ(at_b.result, Result::Success);
  EXPECT_EQ(at_a.Session()->remote_address()->readable(),
            HostAddr(b)->readable());
  EXPECT_EQ(at_b.Session()->remote_address()->readable(),
            HostAddr(a)->readable());
  // both bound the relay all the same, and nothing else went through it
  EXPECT_TRUE(WaitUntil([&]() { return fx.relay().metrics().binds_accepted == 2u; }, 2000));
  a.Stop();
  b.Stop();
  fx.server->Stop();
}

TEST(RelayedPunch, ARelayAloneIsEnough) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  p2p::Agent a{LoopbackAgent()};
  p2p::Agent b{LoopbackAgent()};
  ASSERT_EQ(a.Start(), Result::Success);
  ASSERT_EQ(b.Start(), Result::Success);

  const std::chrono::milliseconds budget(10000);
  const std::chrono::milliseconds relay_delay(100);
  const auto relay = fx.server->address();
  PunchOutcome at_a;
  PunchOutcome at_b;
  PunchBoth(a, OfferOf({Relayed(relay, allocation.tokens[0])}, 23, true, budget, relay_delay), at_a,
            b, OfferOf({Relayed(relay, allocation.tokens[1])}, 23, false, budget, relay_delay), at_b);
  EXPECT_EQ(at_a.result, Result::Success);
  EXPECT_EQ(at_b.result, Result::Success);
  a.Stop();
  b.Stop();
  fx.server->Stop();
}

TEST(RelayedPunch, AMissingTokenIsRefusedUpFront) {
  ASSERT_EQ(Init(), Result::Success);
  p2p::Agent agent{LoopbackAgent()};
  ASSERT_EQ(agent.Start(), Result::Success);
  PunchOutcome outcome;
  // a broker that forgot the token: the relay would never bind it, so the
  // punch says so now instead of timing out later
  agent.Punch(OfferOf({Relayed(InetAddress::from("127.0.0.1", 40000), {})}, 25,
                     true, std::chrono::seconds(5),
                     std::chrono::milliseconds(0)),
             outcome.Callback());
  ASSERT_TRUE(WaitUntil([&]() { return outcome.done.load(); }, 1000));
  EXPECT_EQ(outcome.result, Result::InvalidArgument);
  agent.Stop();
}

TEST(RelayedPunch, AWrongTokenLeavesOnlyTheDirectPath) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  p2p::Agent a{LoopbackAgent()};
  p2p::Agent b{LoopbackAgent()};
  ASSERT_EQ(a.Start(), Result::Success);
  ASSERT_EQ(b.Start(), Result::Success);

  const std::chrono::milliseconds budget(1500);
  const std::chrono::milliseconds relay_delay(100);
  const auto relay = fx.server->address();
  PunchOutcome at_a;
  PunchOutcome at_b;
  PunchBoth(a, OfferOf({Direct(Dead()), Relayed(relay, Forged(allocation.tokens[0]))}, 24, true, budget, relay_delay), at_a,
            b, OfferOf({Direct(Dead()), Relayed(relay, Forged(allocation.tokens[1]))}, 24, false, budget, relay_delay), at_b);
  EXPECT_EQ(at_a.result, Result::Timeout);
  EXPECT_EQ(at_b.result, Result::Timeout);
  EXPECT_EQ(fx.relay().metrics().binds_accepted, 0u);
  EXPECT_GE(fx.relay().metrics().binds_refused, 2u);
  a.Stop();
  b.Stop();
  fx.server->Stop();
}

// what a limit does to the peers has to slow them down, not break them
TEST(RelayedPunch, ASessionSurvivesALimit) {
  ASSERT_EQ(Init(), Result::Success);
  TraversalFixture fx;
  fx.config.relay.max_kbps_per_pairing = 800;
  fx.Start();
  p2p::RelayPairing allocation;
  ASSERT_EQ(fx.relay().Allocate(allocation), Result::Success);
  p2p::Agent a{LoopbackAgent()};
  p2p::Agent b{LoopbackAgent()};
  ASSERT_EQ(a.Start(), Result::Success);
  ASSERT_EQ(b.Start(), Result::Success);
  const auto relay = fx.server->address();
  const std::chrono::milliseconds budget(10000);
  const std::chrono::milliseconds relay_delay(0);
  PunchOutcome at_a;
  PunchOutcome at_b;
  PunchBoth(a,
            OfferOf({Relayed(relay, allocation.tokens[0])}, 41, true, budget,
                    relay_delay),
            at_a, b,
            OfferOf({Relayed(relay, allocation.tokens[1])}, 41, false, budget,
                    relay_delay),
            at_b);
  ASSERT_EQ(at_a.result, Result::Success);
  ASSERT_EQ(at_b.result, Result::Success);
  auto to_b = std::make_shared<NoteCollector>();
  at_a.Session()->SetCodec(MakeNoteCodec());
  at_b.Session()->SetCodec(MakeNoteCodec());
  at_b.Session()->SetHandler(to_b);

  // 200 KB at 100 KB/s, minus the burst
  const auto started = std::chrono::steady_clock::now();
  const int count = 250;
  for (int i = 0; i < count; i++) {
    auto note = std::make_shared<NotePacket>();
    note->text = Incompressible(800, i);
    ASSERT_EQ(at_a.Session()->SendPacket(note), Result::Success);
  }
  EXPECT_TRUE(WaitUntil([&]() { return to_b->count.load() == count; }, 15000))
      << to_b->count.load();
  EXPECT_GT(std::chrono::steady_clock::now() - started,
            std::chrono::milliseconds(1200));
  EXPECT_TRUE(at_a.Session()->IsAlive());
  a.Stop();
  b.Stop();
  fx.server->Stop();
}
