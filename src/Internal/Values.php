<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Internal;

use Clavia\AuthZen\Exception\InvalidValue;

use function array_keys;
use function is_string;
use function sprintf;

/**
 * The checks the information model's values share.
 *
 * @internal
 */
final class Values
{
    /**
     * @return non-empty-string
     *
     * @throws InvalidValue
     */
    public static function nonEmpty(string $value, string $what): string
    {
        if ($value === '') {
            throw new InvalidValue(sprintf('%s must not be empty.', $what));
        }

        return $value;
    }

    /**
     * An object of the information model (AuthZEN 1.0 §10.1.1): members named by strings. An empty
     * array is an empty object; a list is not an object.
     *
     * @param array<array-key, mixed> $value
     *
     * @return array<string, mixed>
     *
     * @throws InvalidValue
     */
    public static function object(array $value, string $what): array
    {
        foreach (array_keys($value) as $name) {
            if (!is_string($name)) {
                throw new InvalidValue(sprintf('%s must be an object, its members named.', $what));
            }
        }

        /** @var array<string, mixed> $value every key is a string */
        return $value;
    }
}
