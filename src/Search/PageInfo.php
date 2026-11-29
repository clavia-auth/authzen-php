<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Search;

/**
 * Where a page of results stands (AuthZEN 1.0 §8.2.2): the token of the next page, empty on the last,
 * and, when the decision point gives them, how many results this page holds and how many match in all.
 */
final readonly class PageInfo
{
    /** @param array<string, mixed> $properties */
    private function __construct(
        public string $nextToken,
        public ?int $count,
        public ?int $total,
        public array $properties,
    ) {
    }

    /**
     * @param array<string, mixed> $properties
     *
     * @internal read from a decision point's answer by the client
     */
    public static function of(string $nextToken, ?int $count = null, ?int $total = null, array $properties = []): self
    {
        return new self($nextToken, $count, $total, $properties);
    }

    public function isLast(): bool
    {
        return $this->nextToken === '';
    }
}
