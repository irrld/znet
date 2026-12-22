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
// Dispatch on a thread the application owns: that the handler stops running on
// the session's own thread, that the session stops reading until the batch
// comes back, and that the handshake is unaffected.
//

#include "znet/executor.h"

#include "session_pair.h"
#include "znet/znet.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

// Holds what it is given rather than running it, so a test decides when the
// application's thread gets around to it. This is the whole contract.
class ManualExecutor : public HandlerExecutor {
 public:
  void Submit(std::function<void()> fn) override {
    submits++;
    queue.push_back(std::move(fn));
  }

  size_t Drain() {
    std::vector<std::function<void()>> batch;
    batch.swap(queue);
    for (auto& fn : batch) {
      fn();
    }
    return batch.size();
  }

  std::vector<std::function<void()>> queue;
  int submits = 0;
};

// Records the thread each packet was dispatched on.
class ThreadWitness : public PacketHandler<ThreadWitness, ProbePacket> {
 public:
  void OnPacket(std::shared_ptr<ProbePacket> packet) {
    seqs.push_back(packet->seq);
    threads.push_back(std::this_thread::get_id());
  }

  std::vector<uint32_t> seqs;
  std::vector<std::thread::id> threads;
};

// The same, for tests whose worker is a real thread.
class LockedExecutor : public HandlerExecutor {
 public:
  void Submit(std::function<void()> fn) override {
    std::lock_guard<std::mutex> lock(mutex_);
    queue_.push_back(std::move(fn));
  }

  void Drain() {
    std::vector<std::function<void()>> batch;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      batch.swap(queue_);
    }
    for (auto& fn : batch) {
      fn();
    }
  }

  size_t size() {
    std::lock_guard<std::mutex> lock(mutex_);
    return queue_.size();
  }

 private:
  std::mutex mutex_;
  std::vector<std::function<void()>> queue_;
};

class Counter : public PacketHandler<Counter, ProbePacket> {
 public:
  explicit Counter(std::atomic<int>* count) : count_(count) {}
  void OnPacket(std::shared_ptr<ProbePacket>) { ++*count_; }

 private:
  std::atomic<int>* count_;
};

std::shared_ptr<ProbePacket> Probe(uint32_t seq) {
  auto packet = std::make_shared<ProbePacket>();
  packet->seq = seq;
  return packet;
}

bool WaitFor(const std::function<bool()>& done) {
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (!done()) {
    if (std::chrono::steady_clock::now() > end) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return true;
}

// A client that sends `count` more messages and hangs up while the server's
// application still sits on the first. Returns how many had been handled when
// the server announced the disconnect.
int HandledBeforeDisconnect(ConnectionType type, int count) {
  auto executor = std::make_shared<LockedExecutor>();
  std::atomic<int> handled{0};
  std::atomic<int> at_disconnect{-1};
  ServerConfig server_config{"127.0.0.1", 0};
  server_config.connection_type = type;
  server_config.child_options.common.handler_executor = executor;
  Server server{server_config};
  server.SetEventCallback([&](Event& event) {
    EventDispatcher dispatcher{event};
    dispatcher.Dispatch<IncomingClientConnectedEvent>(
        [&](IncomingClientConnectedEvent& connected) {
          connected.session()->SetCodec(MakeCodec());
          connected.session()->SetHandler(std::make_shared<Counter>(&handled));
          return false;
        });
    dispatcher.Dispatch<IncomingClientDisconnectedEvent>(
        [&](IncomingClientDisconnectedEvent&) {
          at_disconnect = handled.load();
          return false;
        });
  });
  EXPECT_EQ(server.Bind(), Result::Success);
  EXPECT_EQ(server.Listen(), Result::Success);

  std::atomic<bool> connected{false};
  ClientConfig client_config{"127.0.0.1", server.bind_address()->port()};
  client_config.connection_type = type;
  Client client{client_config};
  client.SetEventCallback([&](Event& event) {
    EventDispatcher dispatcher{event};
    dispatcher.Dispatch<ClientConnectedToServerEvent>(
        [&](ClientConnectedToServerEvent& ready) {
          ready.session()->SetCodec(MakeCodec());
          connected = true;
          return false;
        });
  });
  EXPECT_EQ(client.Bind(), Result::Success);
  EXPECT_EQ(client.Connect(), Result::Success);
  EXPECT_TRUE(WaitFor([&]() { return connected.load(); }));
  auto session = client.client_session();
  EXPECT_EQ(session->SendPacket(Probe(0)), Result::Success);
  EXPECT_TRUE(WaitFor([&]() { return executor->size() == 1; }));
  for (int i = 0; i < count; i++) {
    // the queue is shorter than the longest run here
    EXPECT_TRUE(WaitFor([&]() {
      return session->SendPacket(Probe(i + 1)) == Result::Success;
    }));
  }
  // long enough for all of it to arrive and be acknowledged
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  client.Disconnect();
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_TRUE(WaitFor([&]() {
    executor->Drain();
    return at_disconnect.load() >= 0;
  }));
  server.Stop();
  return at_disconnect;
}

SessionOptions WithExecutor(std::shared_ptr<HandlerExecutor> executor) {
  SessionOptions options;
  options.common.handler_executor = std::move(executor);
  return options;
}

}  // namespace

TEST(HandlerExecutor, DispatchIsDeferredNotDropped) {
  auto executor = std::make_shared<ManualExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  ASSERT_TRUE(pair.Handshake());

  auto witness = std::make_shared<ThreadWitness>();
  pair.server->SetHandler(witness);

  pair.Deliver(pair.Emit(7, 0));
  // the worker decoded it and handed it over, but nothing has run it
  EXPECT_EQ(executor->submits, 1);
  EXPECT_TRUE(witness->seqs.empty());

  EXPECT_EQ(executor->Drain(), 1u);
  ASSERT_EQ(witness->seqs.size(), 1u);
  EXPECT_EQ(witness->seqs[0], 7u);
}

TEST(HandlerExecutor, WholePassIsOneSubmit) {
  auto executor = std::make_shared<ManualExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  ASSERT_TRUE(pair.Handshake());

  auto witness = std::make_shared<ThreadWitness>();
  pair.server->SetHandler(witness);

  // several frames waiting when the worker gets to them, which is the shape a
  // busy tick actually has
  for (uint32_t i = 0; i < 5; i++) {
    pair.server_wire->inbox.push_back(pair.Emit(i, 0).buffer);
  }
  pair.server->Process();
  EXPECT_EQ(executor->submits, 1);

  executor->Drain();
  EXPECT_EQ(witness->seqs, (std::vector<uint32_t>{0, 1, 2, 3, 4}));
}

TEST(HandlerExecutor, ReadingStopsUntilTheBatchComesBack) {
  auto executor = std::make_shared<ManualExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  ASSERT_TRUE(pair.Handshake());

  auto witness = std::make_shared<ThreadWitness>();
  pair.server->SetHandler(witness);

  pair.Deliver(pair.Emit(1, 0));
  ASSERT_EQ(executor->submits, 1);

  // more arrives while the application still holds the first batch
  pair.server_wire->inbox.push_back(pair.Emit(2, 0).buffer);
  pair.server->Process();
  pair.server->Process();
  // untouched in the transport, and no second submission racing the first
  EXPECT_EQ(executor->submits, 1);
  EXPECT_EQ(pair.server_wire->inbox.size(), 1u);

  executor->Drain();
  pair.server->Process();
  EXPECT_EQ(executor->submits, 2);
  executor->Drain();
  EXPECT_EQ(witness->seqs, (std::vector<uint32_t>{1, 2}));
}

TEST(HandlerExecutor, HandshakeStaysOnTheWorker) {
  auto executor = std::make_shared<ManualExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  // pacing the exchange through the application would cost round trips, so it
  // must complete with the executor never touched
  ASSERT_TRUE(pair.Handshake());
  EXPECT_EQ(executor->submits, 0);
  EXPECT_TRUE(pair.client->IsReady());
  EXPECT_TRUE(pair.server->IsReady());
}

TEST(HandlerExecutor, RunsOnTheExecutorsThread) {
  auto executor = std::make_shared<ManualExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  ASSERT_TRUE(pair.Handshake());

  auto witness = std::make_shared<ThreadWitness>();
  pair.server->SetHandler(witness);
  pair.Deliver(pair.Emit(42, 0));

  // a real executor owns a thread; this stands in for one
  std::thread other([&]() { executor->Drain(); });
  other.join();

  ASSERT_EQ(witness->threads.size(), 1u);
  EXPECT_NE(witness->threads[0], std::this_thread::get_id());
}

TEST(HandlerExecutor, HandlerMayBeReplacedFromInsideOne) {
  auto executor = std::make_shared<ManualExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  ASSERT_TRUE(pair.Handshake());

  auto second = std::make_shared<ThreadWitness>();

  // swapping protocol phases from a packet handler is the documented pattern,
  // and stays legal with the handler running off the worker
  class Swapper : public PacketHandler<Swapper, ProbePacket> {
   public:
    Swapper(PeerSession* session, std::shared_ptr<ThreadWitness> next)
        : session_(session), next_(std::move(next)) {}
    void OnPacket(std::shared_ptr<ProbePacket> packet) {
      seen.push_back(packet->seq);
      session_->SetHandler(next_);
    }
    std::vector<uint32_t> seen;

   private:
    PeerSession* session_;
    std::shared_ptr<ThreadWitness> next_;
  };

  auto first = std::make_shared<Swapper>(pair.server.get(), second);
  pair.server->SetHandler(first);

  pair.Deliver(pair.Emit(1, 0));
  executor->Drain();
  EXPECT_EQ(first->seen, (std::vector<uint32_t>{1}));

  pair.Deliver(pair.Emit(2, 0));
  executor->Drain();
  EXPECT_EQ(first->seen, (std::vector<uint32_t>{1}));
  EXPECT_EQ(second->seqs, (std::vector<uint32_t>{2}));
}

TEST(HandlerExecutor, BatchSurvivesTheSession) {
  auto executor = std::make_shared<ManualExecutor>();
  auto witness = std::make_shared<ThreadWitness>();
  {
    Pair pair(/*encryption=*/true, WithExecutor(executor));
    ASSERT_TRUE(pair.Handshake());
    pair.server->SetHandler(witness);
    pair.Deliver(pair.Emit(9, 0));
    ASSERT_EQ(executor->submits, 1);
  }
  // the sessions are gone and the batch is still holding what it needs
  EXPECT_EQ(executor->Drain(), 1u);
  EXPECT_EQ(witness->seqs, (std::vector<uint32_t>{9}));
}

TEST(HandlerExecutor, UnsetLeavesDispatchOnTheWorker) {
  Pair pair;
  ASSERT_TRUE(pair.Handshake());

  auto witness = std::make_shared<ThreadWitness>();
  pair.server->SetHandler(witness);
  pair.Deliver(pair.Emit(3, 0));

  ASSERT_EQ(witness->seqs, (std::vector<uint32_t>{3}));
  EXPECT_EQ(witness->threads[0], std::this_thread::get_id());
  EXPECT_FALSE(pair.server->HasPendingBatch());
}

TEST(HandlerExecutor, LastPacketsArriveBeforeTheDisconnect) {
  EXPECT_EQ(HandledBeforeDisconnect(ConnectionType::ZDT, 1), 2);
  EXPECT_EQ(HandledBeforeDisconnect(ConnectionType::TCP, 1), 2);
  // more than one pass takes
  EXPECT_EQ(HandledBeforeDisconnect(ConnectionType::ZDT, 600), 601);
}

TEST(HandlerExecutor, ThrowingHandlerHandsTheBatchBack) {
  auto executor = std::make_shared<ManualExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  ASSERT_TRUE(pair.Handshake());

  class Thrower : public PacketHandler<Thrower, ProbePacket> {
   public:
    void OnPacket(std::shared_ptr<ProbePacket> packet) {
      seen.push_back(packet->seq);
      if (packet->seq == 1) {
        throw std::runtime_error("handler failed");
      }
    }
    std::vector<uint32_t> seen;
  };
  auto thrower = std::make_shared<Thrower>();
  pair.server->SetHandler(thrower);

  pair.Deliver(pair.Emit(1, 0));
  EXPECT_THROW(executor->Drain(), std::runtime_error);
  EXPECT_FALSE(pair.server->HasPendingBatch());

  pair.Deliver(pair.Emit(2, 0));
  executor->Drain();
  EXPECT_EQ(thrower->seen, (std::vector<uint32_t>{1, 2}));
}

TEST(HandlerExecutor, ReleasedSessionTakesNoNewHandler) {
  auto executor = std::make_shared<ManualExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  ASSERT_TRUE(pair.Handshake());
  auto witness = std::make_shared<ThreadWitness>();
  std::weak_ptr<ThreadWitness> watch = witness;
  pair.server->ReleaseHandler();
  // what a handler still running on the executor may do
  pair.server->SetHandler(witness);
  witness.reset();
  EXPECT_TRUE(watch.expired());
}

// Meant for the thread sanitizer: a handler changes protocol phase while the
// worker encodes.
TEST(HandlerExecutor, CodecMayBeReplacedWhileTheWorkerEncodes) {
  auto executor = std::make_shared<LockedExecutor>();
  Pair pair(/*encryption=*/true, WithExecutor(executor));
  ASSERT_TRUE(pair.Handshake());

  class PhaseChange : public PacketHandler<PhaseChange, ProbePacket> {
   public:
    explicit PhaseChange(PeerSession* session) : session_(session) {}
    void OnPacket(std::shared_ptr<ProbePacket>) {
      session_->SetCodec(MakeCodec());
      session_->SetOutCompression(CompressionType::None);
    }

   private:
    PeerSession* session_;
  };
  pair.server->SetHandler(std::make_shared<PhaseChange>(pair.server.get()));

  std::atomic<bool> stop{false};
  std::thread application([&]() {
    while (!stop.load()) {
      executor->Drain();
    }
  });
  for (uint32_t i = 0; i < 100; i++) {
    pair.server_wire->inbox.push_back(pair.Emit(i, 0).buffer);
    for (uint32_t k = 0; k < 20; k++) {
      // the encoder skips a pass while a setter holds it off, so the queue can
      // fill for a moment
      while (pair.server->SendPacket(Probe(k)) != Result::Success) {
        pair.server->Process();
      }
      pair.server->Process();
    }
  }
  EXPECT_TRUE(WaitFor([&]() { return !pair.server->HasPendingBatch(); }));
  stop = true;
  application.join();
  pair.server->Process();
  EXPECT_EQ(pair.server_wire->sent.size(), 2000u);
}
