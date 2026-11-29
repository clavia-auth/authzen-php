<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Interop;

use Clavia\AuthZen\Credentials\StaticCredentials;
use Clavia\AuthZen\HttpAuthZenClient;
use Clavia\AuthZen\Metadata;
use Clavia\AuthZen\Middleware\AuthZenMiddleware;
use Clavia\AuthZen\Middleware\ProblemResponder;
use Clavia\AuthZen\Test\Support\FakeHttpClient;
use Clavia\AuthZen\Test\Support\Recording;
use Clavia\AuthZen\Test\Support\RecordingHandler;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use stdClass;

use function array_column;
use function array_map;
use function sprintf;
use function substr;

/**
 * The AuthZEN working group's Todo interoperability scenario, recorded (`fixtures/README.md`), played
 * through the client and the middleware against a decision point answering from the recording.
 */
final class TodoScenarioTest extends TestCase
{
    /** @return iterable<string, array{stdClass, bool}> */
    public static function evaluations(): iterable
    {
        foreach (Recording::todo()->evaluationEntries() as $position => $entry) {
            $request = $entry['request'];
            $expected = $entry['expected'];
            self::assertIsBool($expected);
            yield sprintf('#%02d %s', $position, self::describe($request)) => [$request, $expected];
        }
    }

    #[DataProvider('evaluations')]
    public function testTheClientSendsTheRecordedRequestAndReadsTheRecordedDecision(
        stdClass $request,
        bool $expected,
    ): void {
        $http = (new FakeHttpClient())->willAnswer(Recording::todo()->answer(...));

        $decision = self::client($http)->evaluate(Recording::evaluation($request));

        self::assertEquals($request, $http->lastJson(), 'The request is written as the scenario writes it.');
        self::assertSame($expected, $decision->isPermitted());
    }

    #[DataProvider('evaluations')]
    public function testTheMiddlewareLetsThroughExactlyWhatTheScenarioPermits(stdClass $request, bool $expected): void
    {
        $http = (new FakeHttpClient())->willAnswer(Recording::todo()->answer(...));
        $evaluation = Recording::evaluation($request);
        $middleware = new AuthZenMiddleware(
            self::client($http),
            new ProblemResponder(new Psr17Factory(), new Psr17Factory()),
            subject: static fn(): \Clavia\AuthZen\Subject => $evaluation->subject,
            action: $evaluation->action,
            resource: static fn(): \Clavia\AuthZen\Resource => $evaluation->resource,
        );
        $response = $middleware->process(
            new ServerRequest(RequestMethodInterface::METHOD_GET, 'https://todo.example.com/'),
            new RecordingHandler(),
        );

        self::assertSame(
            $expected ? StatusCodeInterface::STATUS_OK : StatusCodeInterface::STATUS_FORBIDDEN,
            $response->getStatusCode(),
        );
    }

    /** @return iterable<string, array{stdClass, list<array{decision: bool}>}> */
    public static function batches(): iterable
    {
        foreach (Recording::todo()->evaluationsEntries() as $position => $entry) {
            $expected = $entry['expected'];
            self::assertIsArray($expected);
            /** @var list<array{decision: bool}> $expected */
            yield sprintf('#%d', $position) => [$entry['request'], $expected];
        }
    }

    /** @param list<array{decision: bool}> $expected */
    #[DataProvider('batches')]
    public function testABatchIsSentAsRecordedAndAnsweredInOrder(stdClass $request, array $expected): void
    {
        $http = (new FakeHttpClient())->willAnswer(Recording::todo()->answer(...));

        $decisions = self::client($http)->evaluations(Recording::evaluations($request));

        self::assertEquals($request, $http->lastJson());
        self::assertSame(
            array_column($expected, 'decision'),
            array_map(static fn(\Clavia\AuthZen\Decision $d): bool => $d->decision, $decisions->decisions),
        );
    }

    private static function client(FakeHttpClient $http): HttpAuthZenClient
    {
        return new HttpAuthZenClient(
            Metadata::defaults('https://todo-pdp.example.com'),
            $http,
            new Psr17Factory(),
            new Psr17Factory(),
            StaticCredentials::header('interop-api-key'),
        );
    }

    private static function describe(stdClass $request): string
    {
        $member = static function (string $entity, string $name) use ($request): string {
            /** @var mixed $object */
            $object = $request->{$entity} ?? null;

            return Recording::string($object instanceof stdClass ? ($object->{$name} ?? null) : null) ?? '?';
        };

        return sprintf(
            '%s %s %s',
            substr($member('subject', 'id'), 0, 12),
            $member('action', 'name'),
            $member('resource', 'type'),
        );
    }
}
