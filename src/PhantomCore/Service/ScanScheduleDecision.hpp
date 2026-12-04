/*
 * ShadowStrike - Enterprise NGAV Platform
 * Copyright (C) 2026 ShadowStrike-Labs
 *
 * Licensed under GNU AGPL-v3. See LICENSE.txt at the repository root.
 */

/**
 * @file ScanScheduleDecision.hpp
 * @brief Pure decision for the weekly scheduled scan: given the persisted schedule
 *        (Home/Scan/ScheduledScan + ScheduledDay + ScheduledHour) and the current
 *        local time, should a scan fire right now?
 *
 * Kept as a free, side-effect-free function in its own header so the day/hour/slot
 * logic - the error-prone part of the scheduler (weekday mapping, once-per-slot) -
 * is unit-tested by execution rather than only driven from a live timer in a VM.
 */

#pragma once

#include <cstdint>
#include <optional>

namespace ShadowStrike::Service {

/**
 * @brief Is the weekly scheduled scan due at the given local time?
 *
 * @param enabled        Home/Scan/ScheduledScan.
 * @param day            Home/Scan/ScheduledDay as ScanScheduleDay: 0=Daily,
 *                       1=Monday .. 6=Saturday, 7=Sunday.
 * @param hour           Home/Scan/ScheduledHour, 0-23.
 * @param nowWday        Current local weekday in C tm_wday form: 0=Sunday .. 6=Saturday.
 * @param nowHour        Current local hour, 0-23.
 * @param nowYday        Current local day-of-year (tm_yday) - the once-per-slot key.
 * @param lastFiredYday  The tm_yday the scheduler last fired on, or nullopt if never.
 * @return true iff a scan should be launched now.
 *
 * Fires at most once per calendar day: the configured hour spans ~60 one-minute poll
 * ticks, and a weekly cadence means the next matching weekday has a different yday, so
 * comparing the last-fired yday both debounces the hour and re-arms next week.
 */
[[nodiscard]] inline bool IsScheduledScanDue(bool enabled,
                                             std::uint32_t day,
                                             std::uint32_t hour,
                                             int nowWday,
                                             int nowHour,
                                             int nowYday,
                                             std::optional<int> lastFiredYday) noexcept {
    if (!enabled) {
        return false;
    }
    if (nowHour != static_cast<int>(hour)) {
        return false;
    }
    if (day != 0u) {  // 0 = Daily: any weekday matches.
        // ScanScheduleDay has Monday=1..Saturday=6, Sunday=7; C tm_wday has
        // Sunday=0, Monday=1..Saturday=6. Only Sunday needs remapping (7 -> 0).
        const int wantWday = (day == 7u) ? 0 : static_cast<int>(day);
        if (nowWday != wantWday) {
            return false;
        }
    }
    if (lastFiredYday.has_value() && *lastFiredYday == nowYday) {
        return false;  // already fired in this slot today.
    }
    return true;
}

}  // namespace ShadowStrike::Service
