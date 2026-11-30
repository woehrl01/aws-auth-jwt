<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Tests\Support;

use Psr\Clock\ClockInterface;

/** A manually advanced clock. */
final class FakeClock implements ClockInterface
{
    private \DateTimeImmutable $now;

    public function __construct(string $start = '2026-01-02T03:04:05Z')
    {
        $this->now = new \DateTimeImmutable($start);
    }

    public function now(): \DateTimeImmutable
    {
        return $this->now;
    }

    public function advance(float $seconds): void
    {
        $micros = (int) round($seconds * 1_000_000);
        $this->now = $this->now->modify(sprintf('%+d microseconds', $micros));
    }
}
