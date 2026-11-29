<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Support;

use Clavia\AuthZen\Action;
use Clavia\AuthZen\Evaluation;
use Clavia\AuthZen\Evaluations;
use Clavia\AuthZen\PartialEvaluation;
use Clavia\AuthZen\Resource;
use Clavia\AuthZen\Subject;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Response;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use stdClass;

use function array_map;
use function array_values;
use function file_get_contents;
use function is_array;
use function is_string;
use function json_decode;
use function json_encode;
use function sprintf;
use function str_ends_with;

/**
 * The AuthZEN interoperability scenario's decision file (`test/Interop/fixtures`): its requests turned
 * into this package's model, and a decision point answering from it.
 */
final class Recording
{
    /** @var list<array{request: stdClass, expected: mixed}> */
    private array $evaluation;

    /** @var list<array{request: stdClass, expected: mixed}> */
    private array $evaluations;

    private function __construct(stdClass $file)
    {
        $this->evaluation = self::entries($file, 'evaluation');
        $this->evaluations = self::entries($file, 'evaluations');
    }

    public static function todo(): self
    {
        $json = file_get_contents(__DIR__ . '/../Interop/fixtures/todo-decisions-authorization-api-1_0-02.json');
        $file = json_decode($json === false ? '' : $json, false, 512, JSON_THROW_ON_ERROR);
        if (!$file instanceof stdClass) {
            throw new RuntimeException('The recording is not a JSON object.');
        }

        return new self($file);
    }

    /** @return list<array{request: stdClass, expected: mixed}> */
    public function evaluationEntries(): array
    {
        return $this->evaluation;
    }

    /** @return list<array{request: stdClass, expected: mixed}> */
    public function evaluationsEntries(): array
    {
        return $this->evaluations;
    }

    /**
     * A decision point answering what the recording expects for a request it recorded, and `400` for
     * any other: a request the client wrote differently finds no answer.
     */
    public function answer(RequestInterface $request): ResponseInterface
    {
        $sent = FakeHttpClient::decode((string) $request->getBody());
        $path = $request->getUri()->getPath();
        $entries = str_ends_with($path, '/evaluations') ? $this->evaluations : $this->evaluation;
        foreach ($entries as $entry) {
            if ($entry['request'] == $sent) {
                return FakeHttpClient::json(
                    is_array(
                        $entry['expected'],
                    ) ? ['evaluations' => $entry['expected']] : ['decision' => $entry['expected']],
                );
            }
        }

        return new Response(StatusCodeInterface::STATUS_BAD_REQUEST, [], 'Not a request of the scenario.');
    }

    public static function evaluation(stdClass $request): Evaluation
    {
        return Evaluation::of(
            self::subject(self::member($request, 'subject')),
            self::action(self::member($request, 'action')),
            self::resource(self::member($request, 'resource')),
            self::properties($request, 'context'),
        );
    }

    public static function evaluations(stdClass $request): Evaluations
    {
        $items = self::member($request, 'evaluations');
        if (!is_array($items)) {
            throw new RuntimeException('A recorded batch without evaluations.');
        }

        return Evaluations::sharing(
            array_map(static function (mixed $item): PartialEvaluation {
                if (!$item instanceof stdClass) {
                    throw new RuntimeException('A recorded evaluation that is not an object.');
                }

                return PartialEvaluation::of(
                    isset($item->subject) ? self::subject($item->subject) : null,
                    isset($item->action) ? self::action($item->action) : null,
                    isset($item->resource) ? self::resource($item->resource) : null,
                    isset($item->context) ? self::properties($item, 'context') : null,
                );
            }, array_values($items)),
            isset($request->subject) ? self::subject($request->subject) : null,
            isset($request->action) ? self::action($request->action) : null,
            isset($request->resource) ? self::resource($request->resource) : null,
            self::properties($request, 'context'),
        );
    }

    /** @return list<array{request: stdClass, expected: mixed}> */
    private static function entries(stdClass $file, string $endpoint): array
    {
        $entries = [];
        /** @var mixed $entry */
        foreach ((array) ($file->{$endpoint} ?? []) as $entry) {
            $request = $entry instanceof stdClass ? ($entry->request ?? null) : null;
            if (!$entry instanceof stdClass || !$request instanceof stdClass) {
                throw new RuntimeException('A recorded entry without a request.');
            }
            $entries[] = ['request' => $request, 'expected' => self::plain($entry->expected ?? null)];
        }

        return $entries;
    }

    private static function subject(mixed $entity): Subject
    {
        return Subject::of(
            self::text($entity, 'type'),
            self::text($entity, 'id'),
            self::properties($entity, 'properties'),
        );
    }

    private static function resource(mixed $entity): Resource
    {
        return Resource::of(
            self::text($entity, 'type'),
            self::text($entity, 'id'),
            self::properties($entity, 'properties'),
        );
    }

    private static function action(mixed $entity): Action
    {
        return Action::named(self::text($entity, 'name'), self::properties($entity, 'properties'));
    }

    private static function member(mixed $object, string $name): mixed
    {
        return $object instanceof stdClass ? ($object->{$name} ?? null) : null;
    }

    private static function text(mixed $object, string $name): string
    {
        return self::string(self::member($object, $name)) ?? throw new RuntimeException(sprintf(
            'A recorded "%s" that is not a string.',
            $name,
        ));
    }

    /** The value when it is a string, for a description or a check. */
    public static function string(mixed $value): ?string
    {
        return is_string($value) ? $value : null;
    }

    /** @return array<string, mixed> */
    private static function properties(mixed $object, string $name): array
    {
        if (self::member($object, $name) === null) {
            return [];
        }
        /** @var mixed $plain */
        $plain = self::plain(self::member($object, $name));
        if (!is_array($plain)) {
            throw new RuntimeException(sprintf('A recorded "%s" that is not an object.', $name));
        }

        /** @var array<string, mixed> $plain */
        return $plain;
    }

    private static function plain(mixed $value): mixed
    {
        return json_decode(json_encode($value, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR);
    }
}
