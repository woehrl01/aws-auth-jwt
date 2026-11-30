<?php

declare(strict_types=1);

namespace Woehrl01\AwsAuthJwt\Internal;

use Psr\Clock\ClockInterface;

/** @internal */
final class SystemClock implements ClockInterface
{
    public function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable();
    }
}
