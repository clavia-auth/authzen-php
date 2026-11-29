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
 * What the subject means to do (AuthZEN 1.0 §5.3): a name, and optional properties such as the
 * action's parameters. With an OpenFGA-backed decision point such as Clavia, the name is a relation of
 * the resource's type (`viewer`, `editor`).
 */
final readonly class Action implements JsonSerializable
{
    /** @param array<string, mixed> $properties */
    private function __construct(public string $name, public array $properties)
    {
    }

    /**
     * @param array<string, mixed> $properties
     *
     * @throws Exception\InvalidValue for an empty name, or properties that are not an object
     */
    public static function named(string $name, array $properties = []): self
    {
        return new self(
            Values::nonEmpty($name, 'An action\'s name'),
            Values::object($properties, 'An action\'s properties'),
        );
    }

    /** @return array{name: string, properties?: object} */
    #[\Override]
    public function jsonSerialize(): array
    {
        $entity = ['name' => $this->name];
        if ($this->properties !== []) {
            $entity['properties'] = (object) $this->properties;
        }

        return $entity;
    }
}
