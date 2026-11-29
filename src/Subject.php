<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

use Clavia\AuthZen\Internal\Values;
use JsonSerializable;

/**
 * The user or machine principal a question is about (AuthZEN 1.0 §5.1): a type, an identifier scoped
 * to it, and optional properties for a decision point that reads them.
 *
 * Use a stable identifier, never an address or a name, which change: for a person the `sub` of their
 * tokens, for an application its client identifier.
 */
final readonly class Subject implements JsonSerializable
{
    /** @param array<string, mixed> $properties */
    private function __construct(public string $type, public string $id, public array $properties)
    {
    }

    /**
     * @param array<string, mixed> $properties
     *
     * @throws Exception\InvalidValue for an empty type or identifier, or properties that are not an object
     */
    public static function of(string $type, string $id, array $properties = []): self
    {
        return new self(
            Values::nonEmpty($type, 'A subject\'s type'),
            Values::nonEmpty($id, 'A subject\'s identifier'),
            Values::object($properties, 'A subject\'s properties'),
        );
    }

    /** @return array{type: string, id: string, properties?: object} */
    #[\Override]
    public function jsonSerialize(): array
    {
        $entity = ['type' => $this->type, 'id' => $this->id];
        if ($this->properties !== []) {
            $entity['properties'] = (object) $this->properties;
        }

        return $entity;
    }
}
