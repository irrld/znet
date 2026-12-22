//
//    Copyright 2026 Metehan Gezer
//
//    Licensed under the Apache License, Version 2.0 (the "License");
//    you may not use this file except in compliance with the License.
//    You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
// API stability: internal (see the wiki, API Stability)

//
// Internal: a private member of PeerSession, public only because that member
// needs the complete type. See HandlerExecutor for what this implements.
//

#ifndef ZNET_DETAIL_HANDLER_BATCH_H_
#define ZNET_DETAIL_HANDLER_BATCH_H_

#include "znet/compat.h"
#include "znet/packet.h"
#include "znet/packet_handler.h"

#include <atomic>
#include <memory>
#include <utility>
#include <vector>

namespace znet {
namespace detail {

/**
 * @brief One session's decoded packets, on their way to the executor's thread.
 *
 * @par Threading
 * Strictly alternating, single producer and single consumer, handed over by
 * `pending_`. The worker fills it and publishes; the executor's thread runs it
 * and hands it back. Neither touches it while the other owns it, which is what
 * lets the packets, the handler reference and the session state a handler
 * installs live here without a lock.
 */
class HandlerBatch {
 public:
  /** @brief Whether the executor's thread still owns this. Worker side. */
  ZNET_NODISCARD bool pending() const {
    return pending_.load(std::memory_order_acquire);
  }

  ZNET_NODISCARD bool empty() const { return packets_.empty(); }

  /** @brief Appends one decoded packet. Worker side, only while !pending(). */
  void Add(std::shared_ptr<Packet> packet) {
    packets_.push_back(std::move(packet));
  }

  /**
   * @brief Hands the batch over and returns the pointer to submit.
   *
   * @param self  this batch's owning reference. The batch takes a copy for the
   *              duration, so the pointer handed to the executor stays valid
   *              even if the session is destroyed before the batch runs. That
   *              keeps the submitted callable down to one pointer, which every
   *              mainstream std::function stores without allocating.
   * @param handler  the handler as of now. Held here rather than read back off
   *              the session, so a session that dies mid-flight cannot pull it
   *              out from under the thread dispatching into it.
   */
  HandlerBatch* Publish(std::shared_ptr<HandlerBatch> self,
                        std::shared_ptr<PacketHandlerBase> handler) {
    handler_ = std::move(handler);
    self_ = std::move(self);
    // last, and releasing: everything above has to be visible to the thread
    // that picks this up.
    pending_.store(true, std::memory_order_release);
    return this;
  }

  /**
   * @brief Dispatches the batch. Runs on the executor's thread, once.
   *
   * A handler that throws takes the rest of the batch with it, but still hands
   * the batch back: the executor may well catch, and a session whose batch
   * never returned would stop reading for good.
   */
  void Run() {
    // an executor hands the callable across a thread boundary and so
    // synchronizes on its own, but this does not depend on it doing so.
    if (!pending_.load(std::memory_order_acquire)) {
      return;
    }
    // cleared before the handover below, so the worker's next Publish() writes
    // into an empty slot rather than racing this. Moved rather than reset, so
    // the batch survives to the end of the function even when this reference
    // is the last one left.
    std::shared_ptr<HandlerBatch> keep = std::move(self_);
    std::shared_ptr<PacketHandlerBase> handler = std::move(handler_);
    // declared last, so it runs first: nothing may touch a member once it has,
    // and `keep` may well be the last reference.
    HandBack hand_back{*this};
    if (handler) {
      for (auto& packet : packets_) {
        handler->Handle(std::move(packet));
      }
    }
  }

 private:
  struct HandBack {
    HandlerBatch& batch;
    ~HandBack() {
      // the storage stays, so a steady stream of batches stops allocating
      batch.packets_.clear();
      // releasing, so the worker that takes the batch back also sees whatever a
      // handler installed on the session: a codec, a replacement handler, a
      // compression setting.
      batch.pending_.store(false, std::memory_order_release);
    }
  };

  std::vector<std::shared_ptr<Packet>> packets_;
  std::shared_ptr<PacketHandlerBase> handler_;
  std::shared_ptr<HandlerBatch> self_;
  std::atomic<bool> pending_{false};
};

/**
 * @brief A handler that collects instead of dispatching.
 *
 * Lets the deferred path reuse MessagePipeline::Dispatch() unchanged: it takes
 * a PacketHandlerBase, and this is one.
 */
class BatchCollector : public PacketHandlerBase {
 public:
  // a pointer, so a session with no executor can still build one and simply
  // never dispatch into it
  explicit BatchCollector(HandlerBatch* batch) : batch_(batch) {}

  void Handle(std::shared_ptr<Packet> packet) override {
    batch_->Add(std::move(packet));
  }

 private:
  HandlerBatch* batch_;
};

}  // namespace detail
}  // namespace znet

#endif  // ZNET_DETAIL_HANDLER_BATCH_H_
