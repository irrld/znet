//
//    Copyright 2026 Metehan Gezer
//
//    Licensed under the Apache License, Version 2.0 (the "License");
//    you may not use this file except in compliance with the License.
//    You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
// API stability: stable (see the wiki, API Stability)

#ifndef ZNET_EXECUTOR_H_
#define ZNET_EXECUTOR_H_

#include "znet/compat.h"

#include <functional>

namespace znet {

/**
 * @brief Where a session runs its packet handler, when that should not be a
 *        network thread.
 *
 * Applications with a thread of their own that owns the world, a game loop or
 * a UI thread, implement this over whatever they already use to get work onto
 * it. Install it with CommonOptions::handler_executor or
 * PeerSession::SetHandlerExecutor and the session's PacketHandlerBase is
 * called from there instead of from the worker driving Process().
 *
 * @par What it does and does not cover
 * Packet dispatch only. Events (connect, disconnect, connection failed,
 * server startup and shutdown) still fire on a network thread, because the
 * connect event is where the codec and handler are installed and that state
 * belongs to the worker. Split a connect handler that does both: wire the
 * session inline, and post whatever touches application state yourself.
 *
 * @par Ordering
 * A session has at most one batch outstanding, so its packets stay in order
 * whatever runs them, and nothing accumulates without bound: a session whose
 * batch has not been run yet stops reading from its transport, which turns a
 * slow consumer into backpressure on the sender rather than a growing queue.
 * Different sessions are independent, so a pool runs them concurrently. Use a
 * single-threaded executor if their handlers share state.
 *
 * @par Lifetime
 * Held by shared_ptr for as long as any session references it. A submitted
 * function is safe to run after its session has been destroyed, and dropping
 * one instead of running it leaks that session's pending batch.
 */
class HandlerExecutor {
 public:
  virtual ~HandlerExecutor() = default;

  /**
   * @brief Hands one batch of handler work to the application's thread.
   *
   * Called from a network thread, once per batch. Store `fn` and run it there;
   * running it inline puts the handler back on the caller, which is the thing
   * this exists to avoid. Run it exactly once.
   *
   * The callable holds a single pointer, so it fits every mainstream
   * std::function without allocating. Move it rather than copying it into a
   * larger closure to keep that.
   */
  virtual void Submit(std::function<void()> fn) = 0;
};

}  // namespace znet

#endif  // ZNET_EXECUTOR_H_
