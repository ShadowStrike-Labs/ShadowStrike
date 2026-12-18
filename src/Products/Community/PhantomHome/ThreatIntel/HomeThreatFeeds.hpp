/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * @file HomeThreatFeeds.hpp
 * @brief Threat feeds the free Home product adds to the ones the engine registers.
 *
 * Some free feeds may be used only by a product that is given away. Botvrij.eu lets
 * anyone use its data and forbids reselling it, "on its own or as part of a larger
 * package", so a paid product must never register it. PhantomCore registers the feeds
 * every product may use (ThreatIntelStore::RegisterDefaultFeeds); this module registers
 * the others, and only the Home product compiles it.
 */

#pragma once

#include <cstdint>

namespace ShadowStrike::Products::Home::ThreatIntel {

/// Register the Home-only feeds with the shared threat-intelligence store. Called from
/// the post-core-start hook, once the engine's own feeds are registered and syncing, so
/// each feed's first sync is scheduled as it is added.
/// @return The number of feeds registered.
uint32_t RegisterHomeFeeds() noexcept;

}  // namespace ShadowStrike::Products::Home::ThreatIntel
