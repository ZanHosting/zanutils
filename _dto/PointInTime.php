<?php

declare(strict_types=1);

namespace ZanHosting\ZanUtils\_dto;

use function gettimeofday;
use function intdiv;

/**
 * Represents a single point in time independent of time zone or locale, stored
 * as milliseconds since the Unix epoch (January 1, 1970, 00:00 UTC). Because a
 * bare integer does not indicate whether it counts seconds or milliseconds,
 * instances must be constructed and read through explicit unit methods:
 * - From Unix seconds: `PointInTime::fromUnixSeconds(unixSeconds: $paidAt)`.
 * - From Unix milliseconds:
 *   `PointInTime::fromUnixMilliseconds(unixMilliseconds: $loggedAt)`.
 * - Current time: `PointInTime::now()`.
 * - Read back with an explicit unit: `unixSeconds()` returns `1763224174`,
 *   `unixMilliseconds()` returns `1763224174192`.
 * - Format for display using your application's formatter or ZanUtils' UTC
 *   helpers (for example, `"2025-11-15 16:29 UTC"`).
 */
final readonly class PointInTime
{
    private const int WEEK_SECONDS = 604_800;

    /** 1970-01-01 was a Thursday; ISO weeks start on the following Monday, four days later. */
    private const int FIRST_MONDAY = 345_600;

    private function __construct(
        private int $unixMilliseconds,
    ) {}

    /** Returns the current time to millisecond precision. */
    public static function now(): self
    {
        ['sec' => $seconds, 'usec' => $microseconds] = gettimeofday();
        return new self(
            unixMilliseconds: ($seconds * 1000) + intdiv($microseconds, 1000),
        );
    }

    /** Creates a PointInTime from whole Unix seconds since the epoch. */
    public static function fromUnixSeconds(int $unixSeconds): self
    {
        return new self(unixMilliseconds: $unixSeconds * 1000);
    }

    /** Creates a PointInTime from Unix milliseconds since the epoch. */
    public static function fromUnixMilliseconds(int $unixMilliseconds): self
    {
        return new self(unixMilliseconds: $unixMilliseconds);
    }

    /**
     * Returns whole seconds since the Unix epoch, flooring negative timestamps
     * toward the past so pre-epoch times stay in their own second.
     */
    public function unixSeconds(): int
    {
        $seconds = intdiv($this->unixMilliseconds, 1000);
        return $this->unixMilliseconds % 1000 < 0 ? $seconds - 1 : $seconds;
    }

    /** Returns milliseconds since the Unix epoch. */
    public function unixMilliseconds(): int
    {
        return $this->unixMilliseconds;
    }

    /**
     * Returns the Unix timestamp for the start of the UTC week containing this
     * moment (weeks begin Monday at 00:00 UTC).
     */
    public function utcWeekStart(): int
    {
        $seconds = $this->unixSeconds();
        return (
            $seconds
                - (((($seconds - self::FIRST_MONDAY) % self::WEEK_SECONDS) + self::WEEK_SECONDS) % self::WEEK_SECONDS)
        );
    }
}
