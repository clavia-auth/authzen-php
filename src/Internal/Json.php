<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Internal;

use JsonException;
use stdClass;

use function array_is_list;
use function array_map;
use function get_object_vars;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function property_exists;
use function sprintf;

/**
 * JSON in and out, read strictly: a member of the wrong type is a malformed answer, never coerced.
 * Members a reader does not ask for are ignored, as AuthZEN 1.0 §10.1.1 and RFC 6749 §5.1 require.
 *
 * Documents are decoded with objects kept objects, so that `{}` and `[]` stay apart, then handed out
 * as arrays.
 *
 * @internal
 */
final class Json
{
    /** Nesting deeper than this is refused: no answer of these APIs comes near it. */
    private const int DEPTH = 64;

    /** @throws JsonException */
    public static function encode(mixed $value): string
    {
        return json_encode(
            $value,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION,
        );
    }

    /**
     * A JSON document whose top level is an object (AuthZEN 1.0 §10.1.1).
     *
     * @throws MalformedJson
     */
    public static function decodeObject(string $json, string $what): stdClass
    {
        try {
            $value = json_decode($json, false, self::DEPTH, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new MalformedJson(sprintf('%s is not JSON.', $what), 0, $e);
        }
        if (!$value instanceof stdClass) {
            throw new MalformedJson(sprintf('%s is not a JSON object.', $what));
        }

        return $value;
    }

    /** @throws MalformedJson */
    public static function string(stdClass $object, string $member, string $what): string
    {
        $value = $object->{$member} ?? null;
        if (!is_string($value)) {
            throw new MalformedJson(sprintf('%s has no string "%s".', $what, $member));
        }

        return $value;
    }

    /** @throws MalformedJson */
    public static function optionalString(stdClass $object, string $member, string $what): ?string
    {
        if (!property_exists($object, $member)) {
            return null;
        }

        return self::string($object, $member, $what);
    }

    /** @throws MalformedJson */
    public static function bool(stdClass $object, string $member, string $what): bool
    {
        $value = $object->{$member} ?? null;
        if (!is_bool($value)) {
            throw new MalformedJson(sprintf('%s has no boolean "%s".', $what, $member));
        }

        return $value;
    }

    /**
     * A non-negative integer, or null when the member is absent.
     *
     * @return int<0, max>|null
     *
     * @throws MalformedJson
     */
    public static function optionalCount(stdClass $object, string $member, string $what): ?int
    {
        if (!property_exists($object, $member)) {
            return null;
        }
        $value = $object->{$member};
        if (!is_int($value) || $value < 0) {
            throw new MalformedJson(sprintf('%s has a "%s" that is not a non-negative integer.', $what, $member));
        }

        return $value;
    }

    /** @throws MalformedJson */
    public static function object(stdClass $object, string $member, string $what): stdClass
    {
        $value = $object->{$member} ?? null;
        if (!$value instanceof stdClass) {
            throw new MalformedJson(sprintf('%s has no object "%s".', $what, $member));
        }

        return $value;
    }

    /** @throws MalformedJson */
    public static function optionalObject(stdClass $object, string $member, string $what): ?stdClass
    {
        if (!property_exists($object, $member)) {
            return null;
        }

        return self::object($object, $member, $what);
    }

    /**
     * @return list<mixed>
     *
     * @throws MalformedJson
     */
    public static function list(stdClass $object, string $member, string $what): array
    {
        $value = $object->{$member} ?? null;
        if (!is_array($value) || !array_is_list($value)) {
            throw new MalformedJson(sprintf('%s has no array "%s".', $what, $member));
        }

        return $value;
    }

    /**
     * An object's members as an array, objects within turned into arrays too.
     *
     * @return array<string, mixed>
     */
    public static function toArray(stdClass $object): array
    {
        return array_map(self::plain(...), get_object_vars($object));
    }

    private static function plain(mixed $value): mixed
    {
        if ($value instanceof stdClass) {
            return self::toArray($value);
        }
        if (is_array($value)) {
            return array_map(self::plain(...), $value);
        }

        return $value;
    }
}
