/*
 * Unit tests for IsScheduledScanDue - the pure decision behind the weekly
 * scheduled scan (Home/Scan/ScheduledScan + ScheduledDay + ScheduledHour).
 *
 * The weekday remap (ScanScheduleDay Sunday=7 -> C tm_wday 0) and the
 * once-per-slot debounce are the error-prone parts, so they are exercised by
 * value here rather than only from a live timer in a VM.
 */
#include "pch.h"
#include <gtest/gtest.h>
#include <optional>
#include "../../../src/PhantomCore/Service/ScanScheduleDecision.hpp"

using ShadowStrike::Service::IsScheduledScanDue;

// Signature: IsScheduledScanDue(enabled, day, hour, nowWday, nowHour, nowYday, lastFiredYday)
//   day: 0=Daily, 1=Mon..6=Sat, 7=Sun   nowWday: 0=Sun..6=Sat (tm_wday)

TEST(ScanScheduleDueTests, FiresAtConfiguredSundayHour) {
    // Default schedule: Sunday(7) 02:00. Now: Sunday (wday 0), 02:00, never fired.
    EXPECT_TRUE(IsScheduledScanDue(true, 7, 2, 0, 2, 100, std::nullopt));
}

TEST(ScanScheduleDueTests, DisabledNeverFires) {
    EXPECT_FALSE(IsScheduledScanDue(false, 7, 2, 0, 2, 100, std::nullopt));
}

TEST(ScanScheduleDueTests, WrongHourDoesNotFire) {
    EXPECT_FALSE(IsScheduledScanDue(true, 7, 2, 0, 1, 100, std::nullopt));
    EXPECT_FALSE(IsScheduledScanDue(true, 7, 2, 0, 3, 100, std::nullopt));
}

TEST(ScanScheduleDueTests, WrongDayDoesNotFire) {
    // Configured Sunday(7); today is Monday (wday 1) at the right hour.
    EXPECT_FALSE(IsScheduledScanDue(true, 7, 2, 1, 2, 100, std::nullopt));
}

TEST(ScanScheduleDueTests, SundaySevenMapsToWdayZero) {
    // The remap most likely to be wrong: ScanScheduleDay Sunday=7 -> tm_wday 0.
    EXPECT_TRUE(IsScheduledScanDue(true, 7, 2, 0, 2, 100, std::nullopt));   // Sun fires
    EXPECT_FALSE(IsScheduledScanDue(true, 7, 2, 6, 2, 100, std::nullopt));  // Sat does not
}

TEST(ScanScheduleDueTests, WeekdaysMapOneToOne) {
    EXPECT_TRUE(IsScheduledScanDue(true, 1, 9, 1, 9, 50, std::nullopt));    // Mon(1)->wday1
    EXPECT_FALSE(IsScheduledScanDue(true, 1, 9, 2, 9, 50, std::nullopt));   // Tue != Mon
    EXPECT_TRUE(IsScheduledScanDue(true, 6, 9, 6, 9, 50, std::nullopt));    // Sat(6)->wday6
}

TEST(ScanScheduleDueTests, DailyMatchesEveryWeekday) {
    for (int wday = 0; wday <= 6; ++wday) {
        EXPECT_TRUE(IsScheduledScanDue(true, 0, 2, wday, 2, 100, std::nullopt))
            << "Daily should fire on wday " << wday;
    }
    EXPECT_FALSE(IsScheduledScanDue(true, 0, 2, 3, 5, 100, std::nullopt));  // Daily still honours hour
}

TEST(ScanScheduleDueTests, FiresOncePerSlotThenReArmsNextDay) {
    EXPECT_FALSE(IsScheduledScanDue(true, 0, 2, 3, 2, 100, 100));  // already fired yday 100
    EXPECT_TRUE(IsScheduledScanDue(true, 0, 2, 4, 2, 101, 100));   // next matching day
}
