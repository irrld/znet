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

#include <gtest/gtest.h>

#include <atomic>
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
