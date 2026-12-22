//
//    Copyright 2026 Metehan Gezer
//
//    Licensed under the Apache License, Version 2.0 (the "License");
//    you may not use this file except in compliance with the License.
//    You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//

#include "znet/init.h"
#include "znet/logger.h"
#include "znet/p2p/traversal_server.h"

#include "cxxopts.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

using namespace znet;

namespace {

std::atomic<bool> stopping_{false};

void OnSignal(int) {
  stopping_.store(true);
}

// written aside and moved over, so a reader never sees half a number. Whoever
// reports it can take the file away: a new one means the relay still runs
void WriteLoad(const std::string& path, uint64_t pairings) {
  const std::string aside = path + ".tmp";
  std::ofstream(aside) << pairings << "\n";
  if (std::rename(aside.c_str(), path.c_str()) != 0) {
    // Windows does not replace a file
    std::remove(path.c_str());
    std::rename(aside.c_str(), path.c_str());
  }
}

}  // namespace

int main(int argc, char* argv[]) {
  cxxopts::Options opts(
      "traversal-server",
      "Relays peers that cannot reach each other and tells peers their public "
      "address. It never talks to the broker: both share ZNET_RELAY_KEYS, "
      "written id:base64,id:base64, and the broker signs what a peer may do.");
  opts.add_options()
      ("i,id", "Name of this relay, the one the broker signs tokens for",
       cxxopts::value<std::string>())
      ("p,port", "UDP port to listen on",
       cxxopts::value<uint16_t>()->default_value("5002"))
      ("t,target", "Host to listen on",
       cxxopts::value<std::string>()->default_value("0.0.0.0"))
      ("max-pairings", "Pairings carried at once",
       cxxopts::value<size_t>()->default_value("4096"))
      ("max-kbps", "Limit per pairing whatever its token allows, 0 for none",
       cxxopts::value<uint32_t>()->default_value("0"))
      ("load-file", "Writes the number of pairings to this file every 2 seconds",
       cxxopts::value<std::string>()->default_value(""))
      ("reflector-only", "Only tell peers their address, relay nothing")
      ("h,help", "Print usage");

  p2p::TraversalServerConfig config;
  std::string load_file;
  try {
    const auto result = opts.parse(argc, argv);
    if (result["help"].as<bool>()) {
      std::cout << opts.help() << "\n";
      return 0;
    }
    config.bind_address = result["target"].as<std::string>();
    config.port = result["port"].as<uint16_t>();
    config.enable_relay = !result["reflector-only"].as<bool>();
    config.relay.max_allocations = result["max-pairings"].as<size_t>();
    config.relay.max_kbps_per_pairing = result["max-kbps"].as<uint32_t>();
    load_file = result["load-file"].as<std::string>();
    if (config.enable_relay) {
      if (result.count("id") == 0) {
        std::cerr << "--id is missing\n";
        return 1;
      }
      config.relay.id = result["id"].as<std::string>();
      const char* keys = std::getenv("ZNET_RELAY_KEYS");
      if (keys == nullptr || p2p::RelayKeys::Parse(keys, config.relay.keys) !=
                                 Result::Success) {
        std::cerr << "ZNET_RELAY_KEYS has to be id:base64, at least 32 bytes "
                     "each, several separated by commas\n";
        return 1;
      }
    }
  } catch (const cxxopts::exceptions::exception& error) {
    std::cerr << error.what() << "\n";
    return 1;
  }

  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);
  Result result = Init();
  if (result != Result::Success) {
    ZNET_LOG_ERROR("Cannot initialize: {}", GetResultString(result));
    return 1;
  }
  p2p::TraversalServer server{config};
  result = server.Start();
  if (result != Result::Success) {
    ZNET_LOG_ERROR("Cannot listen on {}:{}: {}", config.bind_address,
                   config.port, GetResultString(result));
    return 1;
  }

  int ticks = 0;
  while (!stopping_.load()) {
    if (config.enable_relay && ticks % 10 == 0 && !load_file.empty()) {
      WriteLoad(load_file, server.relay()->allocation_count());
    }
    if (config.enable_relay && ticks % 300 == 299) {
      const p2p::RelayMetrics metrics = server.relay()->metrics();
      ZNET_LOG_INFO(
          "{} pairings, {} so far, {} MB relayed, {} binds refused, {} "
          "datagrams over a limit",
          metrics.allocations_active, metrics.allocations_total,
          metrics.bytes_relayed / 1000000, metrics.binds_refused,
          metrics.datagrams_limited);
    }
    ticks++;
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  server.Stop();
  return 0;
}
