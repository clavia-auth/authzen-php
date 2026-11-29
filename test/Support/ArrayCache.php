<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Support;

use DateInterval;
use DateTimeImmutable;
use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;

use function array_keys;

/**
 * A PSR-16 cache in memory, its lifetimes read on the clock it is given, recording the lifetimes it is
 * asked to keep values for.
 */
final class ArrayCache implements CacheInterface
{
    /** @var array<string, array{mixed, ?int}> */
    private array $values = [];

    /** @var array<string, int|null> */
    public array $ttls = [];

    public function __construct(private readonly ClockInterface $clock = new FrozenClock())
    {
    }

    #[\Override]
    public function get(string $key, mixed $default = null): mixed
    {
        if (!$this->has($key)) {
            return $default;
        }

        return $this->values[$key][0];
    }

    #[\Override]
    public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
    {
        if ($ttl instanceof DateInterval) {
            $ttl = (new DateTimeImmutable('@0'))->add($ttl)->getTimestamp();
        }
        $this->ttls[$key] = $ttl;
        $this->values[$key] = [$value, $ttl === null ? null : $this->now() + $ttl];

        return true;
    }

    #[\Override]
    public function delete(string $key): bool
    {
        unset($this->values[$key]);

        return true;
    }

    #[\Override]
    public function clear(): bool
    {
        $this->values = [];

        return true;
    }

    /** @return iterable<string, mixed> */
    #[\Override]
    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        /** @var mixed $key */
        foreach ($keys as $key) {
            yield (string) $key => $this->get((string) $key, $default);
        }
    }

    #[\Override]
    public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
    {
        /**
         * @var mixed $key
         * @var mixed $value
         */
        foreach ($values as $key => $value) {
            $this->set((string) $key, $value, $ttl);
        }

        return true;
    }

    #[\Override]
    public function deleteMultiple(iterable $keys): bool
    {
        /** @var mixed $key */
        foreach ($keys as $key) {
            $this->delete((string) $key);
        }

        return true;
    }

    #[\Override]
    public function has(string $key): bool
    {
        if (!isset($this->values[$key])) {
            return false;
        }
        $expiresAt = $this->values[$key][1];
        if ($expiresAt !== null && $this->now() >= $expiresAt) {
            unset($this->values[$key]);

            return false;
        }

        return true;
    }

    /** @return list<string> */
    public function keys(): array
    {
        return array_keys($this->values);
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }
}
