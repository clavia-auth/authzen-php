<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Search;

use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Internal\Values;
use JsonSerializable;

/**
 * Which page of a search to answer (AuthZEN 1.0 §8.2.1): at most `limit` results, after the page whose
 * answer gave `token`. Every other value of a search must stay as it was from one page to the next.
 */
final readonly class Page implements JsonSerializable
{
    /** @param array<string, mixed> $properties */
    private function __construct(public ?int $limit, public ?string $token, public array $properties)
    {
    }

    /**
     * @param array<string, mixed> $properties implementation-specific, for a decision point that
     *                                         declares the capability defining them (§8.2.1)
     *
     * @throws InvalidValue for a negative limit, an empty token, or properties that are not an object
     */
    public static function of(?int $limit = null, ?string $token = null, array $properties = []): self
    {
        if ($limit !== null && $limit < 0) {
            throw new InvalidValue('A page\'s limit must not be negative.');
        }

        return new self(
            $limit,
            $token === null ? null : Values::nonEmpty($token, 'A page token'),
            Values::object($properties, 'A page\'s properties'),
        );
    }

    /** The same page size and properties, after the page that answered `$nextToken`. */
    public function after(string $nextToken): self
    {
        return new self($this->limit, Values::nonEmpty($nextToken, 'A page token'), $this->properties);
    }

    /** @return array{token?: string, limit?: int, properties?: object} */
    #[\Override]
    public function jsonSerialize(): array
    {
        $page = [];
        if ($this->token !== null) {
            $page['token'] = $this->token;
        }
        if ($this->limit !== null) {
            $page['limit'] = $this->limit;
        }
        if ($this->properties !== []) {
            $page['properties'] = (object) $this->properties;
        }

        return $page;
    }
}
