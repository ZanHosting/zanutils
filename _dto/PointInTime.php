<?php

declare(strict_types=1);

namespace ZanHosting\ZanUtils\_dto;

use function gettimeofday;
use function intdiv;

/**
 * One moment in time, the same moment everywhere on Earth: how long after
 * the Unix epoch (1 January 1970, 00:00 UTC) it is, to the millisecond. It
 * has no time zone and no language; whatever writes it for a person adds
 * those. A bare number can't say whether it counts seconds or
 * milliseconds, so a PointInTime is made only by naming the unit its
 * number counts, and read only by naming the unit wanted.
 * - From Unix seconds:
 *   `PointInTime::fromUnixSeconds(unixSeconds: $paidAt)`.
 * - From Unix milliseconds:
 *   `PointInTime::fromUnixMilliseconds(unixMilliseconds: $loggedAt)`.
 * - Now: `PointInTime::now()`.
 * - Read back as a number by naming its unit: `unixSeconds()` gives
 *   1763224174, `unixMilliseconds()` gives 1763224174192.
 * - Written for a person by whatever formatter the application provides,
 *   or by ZanUtils' UTC forms ("2025-11-15 16:29 UTC").
 * So a number becomes a moment where its unit is known, and nothing can
 * write it as the wrong one.
 */
final readonly class PointInTime
{
    private const int WEEK_SECONDS = 604_800;

    /** 1970-01-01 was a Thursday: weeks start on the Monday four days later. */
    private const int FIRST_MONDAY = 345_600;

    private function __construct(
        private int $unixMilliseconds,
    ) {}

    /** Now, to the millisecond. */
    public static function now(): self
    {
        ['sec' => $seconds, 'usec' => $microseconds] = gettimeofday();
        return new self(
            unixMilliseconds: ($seconds * 1000) + intdiv($microseconds, 1000),
        );
    }

    /** `$unixSeconds` whole seconds after the Unix epoch. */
    public static function fromUnixSeconds(int $unixSeconds): self
    {
        return new self(unixMilliseconds: $unixSeconds * 1000);
    }

    /** `$unixMilliseconds` after the Unix epoch. */
    public static function fromUnixMilliseconds(int $unixMilliseconds): self
    {
        return new self(unixMilliseconds: $unixMilliseconds);
    }

    /**
     * Whole seconds since the Unix epoch, the part of a second dropped
     * toward the past, so a moment before the epoch keeps its own second.
     */
    public function unixSeconds(): int
    {
        $seconds = intdiv($this->unixMilliseconds, 1000);
        return $this->unixMilliseconds % 1000 < 0 ? $seconds - 1 : $seconds;
    }

    /** Milliseconds since the Unix epoch. */
    public function unixMilliseconds(): int
    {
        return $this->unixMilliseconds;
    }

    /**
     * The Unix second the UTC week holding this moment starts: weeks
     * start on a Monday at midnight UTC, as statistics and their graphs
     * count them.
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
