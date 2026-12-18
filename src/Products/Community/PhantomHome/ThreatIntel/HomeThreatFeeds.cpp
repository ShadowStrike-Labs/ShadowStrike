/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * @file HomeThreatFeeds.cpp
 * @see  HomeThreatFeeds.hpp for why these feeds are registered here and not by the engine.
 */

#include "pch.h"

#include "HomeThreatFeeds.hpp"

#include "../../../../PhantomCore/ThreatIntel/ThreatIntelStore.hpp"
#include "../../../../PhantomCore/Utils/Logger.hpp"

namespace ShadowStrike::Products::Home::ThreatIntel {

namespace {
constexpr const wchar_t* kLogCategory = L"HomeThreatFeeds";
}  // namespace

uint32_t RegisterHomeFeeds() noexcept {
    try {
        using ::ShadowStrike::ThreatIntel::ThreatFeedConfig;
        using ::ShadowStrike::ThreatIntel::ThreatIntelStore;

        const auto store = ThreatIntelStore::Shared();
        if (!store || !store->IsInitialized()) {
            SS_LOG_WARN(kLogCategory,
                L"The threat-intelligence store is not open; the Home feeds are not registered");
            return 0;
        }

        uint32_t registered = 0;

        // BOTVRIJ.EU, FOR A PRODUCT THAT IS GIVEN AWAY ONLY. Its terms of use: "You can
        // use the data freely, at your own risk. You may not resell it, on its own or as
        // part of a larger package." Home is free; a paid edition must not register it.
        if (store->RegisterFeed(ThreatFeedConfig::CreateBotvrij())) {
            ++registered;
        }

        return registered;
    } catch (...) {
        SS_LOG_ERROR(kLogCategory, L"Registering the Home feeds threw; they are not registered");
        return 0;
    }
}

}  // namespace ShadowStrike::Products::Home::ThreatIntel
