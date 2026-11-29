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
 * The target of a question (AuthZEN 1.0 §5.2): a type, an identifier scoped to it, and optional
 * properties for a decision point that reads them.
 */
final readonly class Resource implements JsonSerializable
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
            Values::nonEmpty($type, 'A resource\'s type'),
            Values::nonEmpty($id, 'A resource\'s identifier'),
            Values::object($properties, 'A resource\'s properties'),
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
