<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Unit;

use Clavia\AuthZen\Action;
use Clavia\AuthZen\Credentials\Credentials;
use Clavia\AuthZen\Credentials\StaticCredentials;
use Clavia\AuthZen\Evaluation;
use Clavia\AuthZen\Evaluations;
use Clavia\AuthZen\EvaluationsSemantic;
use Clavia\AuthZen\Exception\DecisionPointUnavailable;
use Clavia\AuthZen\Exception\RequestRejected;
use Clavia\AuthZen\Exception\UnsupportedOperation;
use Clavia\AuthZen\HttpAuthZenClient;
use Clavia\AuthZen\Metadata;
use Clavia\AuthZen\MetadataProvider;
use Clavia\AuthZen\PartialEvaluation;
use Clavia\AuthZen\Resource;
use Clavia\AuthZen\Search\ActionSearch;
use Clavia\AuthZen\Search\Page;
use Clavia\AuthZen\Search\ResourceSearch;
use Clavia\AuthZen\Search\SubjectSearch;
use Clavia\AuthZen\Subject;
use Clavia\AuthZen\Test\Support\FakeHttpClient;
use Clavia\AuthZen\Test\Support\NetworkFailure;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Request;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

use function array_map;
use function count;
use function in_array;
use function json_decode;

/**
 * The HTTPS binding (AuthZEN 1.0 §10.1) as a policy enforcement point uses it: what is sent, and which
 * answers are answers.
 */
final class HttpAuthZenClientTest extends TestCase
{
    private const string PDP = 'https://pdp.example.com';

    private FakeHttpClient $http;

    #[\Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
    }

    public function testAnEvaluationIsPostedAsJsonWithTheCredentialsAndTheRequestId(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(['decision' => true], headers: ['X-Request-ID' => 'bfe9eb29']));

        $decision = $this->client(StaticCredentials::bearer('mF_9.B5f-4.1JqM'))->evaluate(self::question(), 'bfe9eb29');

        self::assertTrue($decision->isPermitted());
        $request = $this->http->last();
        self::assertSame(RequestMethodInterface::METHOD_POST, $request->getMethod());
        self::assertSame(self::PDP . '/access/v1/evaluation', (string) $request->getUri());
        self::assertSame('application/json', $request->getHeaderLine('Content-Type'));
        self::assertSame('Bearer mF_9.B5f-4.1JqM', $request->getHeaderLine('Authorization'));
        self::assertSame('bfe9eb29', $request->getHeaderLine('X-Request-ID'));
        self::assertEquals(
            json_decode('{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"can_read"},'
                . '"resource":{"type":"todo","id":"1"}}'),
            $this->http->lastJson(),
        );
    }

    public function testADenialIsAnAnswerAndItsContextIsKept(): void
    {
        // §5.5.2.1: reasons in the decision's context, members not defined ignored.
        $this->http->willAnswer(FakeHttpClient::json([
            'decision' => false,
            'context' => ['reason_user' => ['en-403' => 'Insufficient privileges.']],
            'unknown' => 1,
        ]));

        $decision = $this->client()->evaluate(self::question());

        self::assertFalse($decision->isPermitted());
        self::assertSame(['reason_user' => ['en-403' => 'Insufficient privileges.']], $decision->context);
    }

    public function testRefusedCredentialsAreRenewedAndTheQuestionAskedOnceMore(): void
    {
        $credentials = new class implements Credentials {
            public int $renewals = 0;

            #[\Override]
            public function authorization(): string
            {
                return 'Bearer token-' . $this->renewals;
            }

            #[\Override]
            public function renew(): bool
            {
                $this->renewals++;

                return true;
            }
        };
        $this->http->willAnswer(
            new Response(StatusCodeInterface::STATUS_UNAUTHORIZED),
            FakeHttpClient::json(['decision' => true]),
        );

        self::assertTrue($this->client($credentials)->evaluate(self::question())->isPermitted());
        self::assertSame(1, $credentials->renewals);
        self::assertSame('Bearer token-1', $this->http->last()->getHeaderLine('Authorization'));
    }

    public function testCredentialsRefusedTwiceAreARejection(): void
    {
        $this->http->willAnswer(
            new Response(StatusCodeInterface::STATUS_UNAUTHORIZED),
            new Response(StatusCodeInterface::STATUS_UNAUTHORIZED, [], 'Unauthorized'),
        );
        $credentials = new class implements Credentials {
            #[\Override]
            public function authorization(): string
            {
                return 'Bearer t';
            }

            #[\Override]
            public function renew(): bool
            {
                return true;
            }
        };

        try {
            $this->client($credentials)->evaluate(self::question());
            self::fail('A refusal was taken for an answer.');
        } catch (RequestRejected $e) {
            self::assertSame(StatusCodeInterface::STATUS_UNAUTHORIZED, $e->status());
            self::assertSame('Unauthorized', $e->detail());
            self::assertStringNotContainsString('Unauthorized', $e->getMessage(), 'The body is kept apart.');
        }
        self::assertCount(2, $this->http->requests);
    }

    public function testCredentialsThatCannotBeRenewedAreNotTriedAgain(): void
    {
        $this->http->willAnswer(new Response(StatusCodeInterface::STATUS_UNAUTHORIZED));

        $this->expectException(RequestRejected::class);

        try {
            $this->client(StaticCredentials::header('api-key'))->evaluate(self::question());
        } finally {
            self::assertCount(1, $this->http->requests);
        }
    }

    /** @return iterable<string, array{int}> */
    public static function refusals(): iterable
    {
        yield 'a question that cannot be asked' => [StatusCodeInterface::STATUS_BAD_REQUEST];
        yield 'a caller it does not serve' => [StatusCodeInterface::STATUS_FORBIDDEN];
        yield 'not JSON' => [StatusCodeInterface::STATUS_UNSUPPORTED_MEDIA_TYPE];
    }

    #[DataProvider('refusals')]
    public function testAClientErrorIsARejection(int $status): void
    {
        $this->http->willAnswer(
            new Response($status, ['Content-Type' => 'application/problem+json'], '{"status":' . $status . '}'),
        );

        $this->expectException(RequestRejected::class);
        $this->expectExceptionCode($status);

        $this->client()->evaluate(self::question());
    }

    /** @return iterable<string, array{ResponseInterface|\Closure(): NetworkFailure}> */
    public static function nonAnswers(): iterable
    {
        yield 'a failure' => [
            new Response(StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR, [], '{"decision": true}'),
        ];
        yield 'unavailable' => [new Response(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE)];
        yield 'a redirect' => [
            new Response(StatusCodeInterface::STATUS_TEMPORARY_REDIRECT, ['Location' => 'https://evil.example.com/']),
        ];
        yield 'a success that is not 200' => [new Response(StatusCodeInterface::STATUS_NO_CONTENT)];
        yield 'not JSON' => [new Response(StatusCodeInterface::STATUS_OK, [], '<html>yes</html>')];
        yield 'a JSON array' => [new Response(StatusCodeInterface::STATUS_OK, [], '[true]')];
        yield 'no decision' => [FakeHttpClient::json(['context' => []])];
        yield 'a decision that is a string' => [FakeHttpClient::json(['decision' => 'true'])];
        yield 'a decision that is a number' => [FakeHttpClient::json(['decision' => 1])];
        yield 'a context that is not an object' => [FakeHttpClient::json(['decision' => true, 'context' => 'ok'])];
        yield 'an answer to another request' => [
            FakeHttpClient::json(['decision' => true], headers: ['X-Request-ID' => 'other']),
        ];
        yield 'a timeout' => [
            static fn(): NetworkFailure => new NetworkFailure(
                new Request(RequestMethodInterface::METHOD_POST, self::PDP),
            ),
        ];
    }

    /** @param ResponseInterface|\Closure(): NetworkFailure $answer */
    #[DataProvider('nonAnswers')]
    public function testAnythingButADecisionLeavesTheDecisionPointUnavailable(ResponseInterface|\Closure $answer): void
    {
        $this->http->willAnswer($answer instanceof ResponseInterface ? $answer : $answer());

        $this->expectException(DecisionPointUnavailable::class);

        $this->client()->evaluate(self::question(), 'mine');
    }

    public function testAnApiTheDecisionPointDoesNotOfferIsNotCalled(): void
    {
        $client = new HttpAuthZenClient(
            new class implements MetadataProvider {
                #[\Override]
                public function metadata(): Metadata
                {
                    $document = new \stdClass();
                    $document->policy_decision_point = 'https://pdp.example.com';
                    $document->access_evaluation_endpoint = 'https://pdp.example.com/e';

                    return Metadata::fromDocument($document, 'https://pdp.example.com');
                }
            },
            $this->http,
            new Psr17Factory(),
            new Psr17Factory(),
        );

        $this->expectException(UnsupportedOperation::class);

        try {
            $client->evaluations(Evaluations::of([self::question()]));
        } finally {
            self::assertSame([], $this->http->requests);
        }
    }

    public function testDiscoveryFindsTheEndpoints(): void
    {
        $this->http->willAnswer(
            FakeHttpClient::json([
                'policy_decision_point' => self::PDP,
                'access_evaluation_endpoint' => 'https://decide.example.com/v1/evaluate',
            ]),
            FakeHttpClient::json(['decision' => false]),
        );

        HttpAuthZenClient::discover(self::PDP, $this->http, new Psr17Factory())->evaluate(self::question());

        self::assertSame('https://decide.example.com/v1/evaluate', (string) $this->http->last()->getUri());
    }

    public function testABatchIsAnsweredInTheOrderAsked(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(['evaluations' => [
            ['decision' => true],
            [
                'decision' => false,
                'context' => [
                    'error' => ['status' => StatusCodeInterface::STATUS_NOT_FOUND, 'message' => 'Resource not found'],
                ],
            ],
            ['decision' => true],
        ]]));
        $batch = Evaluations::sharing(
            [
                PartialEvaluation::of(resource: Resource::of('document', 'a')),
                PartialEvaluation::of(resource: Resource::of('document', 'b')),
                PartialEvaluation::of(resource: Resource::of('document', 'c')),
            ],
            subject: Subject::of('user', 'alice@example.com'),
            action: Action::named('can_read'),
        );

        $decisions = $this->client()->evaluations($batch);

        self::assertSame(self::PDP . '/access/v1/evaluations', (string) $this->http->last()->getUri());
        self::assertCount(3, $decisions);
        self::assertTrue($decisions->at(0)?->isPermitted());
        self::assertSame(
            ['error' => ['status' => StatusCodeInterface::STATUS_NOT_FOUND, 'message' => 'Resource not found']],
            $decisions->at(1)?->context,
        );
        self::assertFalse($decisions->allPermitted());
        self::assertTrue($decisions->anyPermitted());
    }

    /** @return iterable<string, array{EvaluationsSemantic, list<bool>}> */
    public static function shortCircuits(): iterable
    {
        yield 'deny on first deny, stopped' => [EvaluationsSemantic::DenyOnFirstDeny, [true, false]];
        yield 'deny on first deny, all answered' => [EvaluationsSemantic::DenyOnFirstDeny, [true, true, true]];
        yield 'permit on first permit, stopped' => [EvaluationsSemantic::PermitOnFirstPermit, [false, true]];
        yield 'permit on first permit, the first' => [EvaluationsSemantic::PermitOnFirstPermit, [true]];
        yield 'a decision point ignoring the semantic' => [EvaluationsSemantic::DenyOnFirstDeny, [false, true, false]];
    }

    /** @param list<bool> $answers */
    #[DataProvider('shortCircuits')]
    public function testAShortCircuitAnswersUpToTheQuestionThatStopsIt(
        EvaluationsSemantic $semantic,
        array $answers,
    ): void {
        $this->http->willAnswer(self::decisions($answers));

        $decisions = $this->client()->evaluations(self::batchOfThree($semantic));

        self::assertCount(count($answers), $decisions);
        self::assertSame(count($answers) === 3 && !in_array(false, $answers, true), $decisions->allPermitted());
        self::assertNull($decisions->at(count($answers)), 'A question not answered has no decision.');
    }

    /** @return iterable<string, array{EvaluationsSemantic, list<bool>}> */
    public static function answersOutOfTheirSemantic(): iterable
    {
        yield 'execute all, one missing' => [EvaluationsSemantic::ExecuteAll, [true, true]];
        yield 'one too many' => [EvaluationsSemantic::ExecuteAll, [true, true, true, true]];
        yield 'none' => [EvaluationsSemantic::DenyOnFirstDeny, []];
        yield 'deny on first deny, stopped on a permit' => [EvaluationsSemantic::DenyOnFirstDeny, [true, true]];
        yield 'deny on first deny, went past a denial' => [EvaluationsSemantic::DenyOnFirstDeny, [false, false]];
        yield 'permit on first permit, stopped on a denial' => [EvaluationsSemantic::PermitOnFirstPermit, [false]];
    }

    /** @param list<bool> $answers */
    #[DataProvider('answersOutOfTheirSemantic')]
    public function testABatchAnsweredOutOfItsSemanticIsNoAnswer(EvaluationsSemantic $semantic, array $answers): void
    {
        $this->http->willAnswer(self::decisions($answers));

        $this->expectException(DecisionPointUnavailable::class);

        $this->client()->evaluations(self::batchOfThree($semantic));
    }

    public function testASubjectSearchReadsItsPage(): void
    {
        // §8.2.2: the example of a first page of two results out of three.
        $this->http->willAnswer(FakeHttpClient::json([
            'page' => ['next_token' => 'a3M9NDU2O3N6PTI=', 'count' => 2, 'total' => 3],
            'results' => [
                ['type' => 'user', 'id' => 'alice@example.com'],
                ['type' => 'user', 'id' => 'bob@example.com'],
            ],
        ]));
        $search = SubjectSearch::of(
            'user',
            Action::named('can_read'),
            Resource::of('account', '123'),
            page: Page::of(2),
        );

        $results = $this->client()->searchSubjects($search);

        self::assertSame(self::PDP . '/access/v1/search/subject', (string) $this->http->last()->getUri());
        self::assertSame(
            ['alice@example.com', 'bob@example.com'],
            array_map(static fn(Subject $s) => $s->id, $results->results),
        );
        self::assertSame('a3M9NDU2O3N6PTI=', $results->nextToken());
        self::assertSame(3, $results->page?->total);
        self::assertNotNull($search->after($results));
    }

    public function testAResourceSearchAndAnActionSearchReadTheirEntities(): void
    {
        $this->http->willAnswer(
            FakeHttpClient::json(['page' => ['next_token' => ''], 'results' => [
                ['type' => 'account', 'id' => '123', 'properties' => ['owner' => 'alice']],
            ]]),
            FakeHttpClient::json(['results' => [['name' => 'can_read'], ['name' => 'can_write']]]),
        );
        $alice = Subject::of('user', 'alice@example.com');

        $resources = $this->client()->searchResources(ResourceSearch::of($alice, Action::named('can_read'), 'account'));
        $actions = $this->client()->searchActions(ActionSearch::of($alice, Resource::of('account', '123')));

        self::assertSame(['owner' => 'alice'], $resources->results[0]->properties);
        self::assertNull($resources->nextToken());
        self::assertSame(['can_read', 'can_write'], array_map(static fn(Action $a) => $a->name, $actions->results));
        self::assertSame(self::PDP . '/access/v1/search/action', (string) $this->http->last()->getUri());
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function malformedResults(): iterable
    {
        yield 'no results' => [['page' => ['next_token' => '']]];
        yield 'results that are an object' => [['results' => ['a' => ['type' => 'user', 'id' => 'a']]]];
        yield 'a result of another type (§8.3)' => [['results' => [['type' => 'group', 'id' => 'admins']]]];
        yield 'a result without identifier' => [['results' => [['type' => 'user']]]];
        yield 'a page without next token' => [['page' => ['count' => 0], 'results' => []]];
        yield 'a negative count' => [['page' => ['next_token' => '', 'count' => -1], 'results' => []]];
    }

    /** @param array<string, mixed> $answer */
    #[DataProvider('malformedResults')]
    public function testSearchResultsThatAreNotTheSpecificationsAreNoAnswer(array $answer): void
    {
        $this->http->willAnswer(FakeHttpClient::json($answer));

        $this->expectException(DecisionPointUnavailable::class);

        $this->client()->searchSubjects(
            SubjectSearch::of('user', Action::named('can_read'), Resource::of('account', '1')),
        );
    }

    private function client(?Credentials $credentials = null): HttpAuthZenClient
    {
        return new HttpAuthZenClient(
            Metadata::defaults(self::PDP),
            $this->http,
            new Psr17Factory(),
            new Psr17Factory(),
            $credentials ?? StaticCredentials::bearer('token'),
        );
    }

    private static function question(): Evaluation
    {
        return Evaluation::of(
            Subject::of('user', 'alice@example.com'),
            Action::named('can_read'),
            Resource::of('todo', '1'),
        );
    }

    private static function batchOfThree(EvaluationsSemantic $semantic): Evaluations
    {
        return Evaluations::of([self::question(), self::question(), self::question()], $semantic);
    }

    /** @param list<bool> $answers */
    private static function decisions(array $answers): ResponseInterface
    {
        return FakeHttpClient::json(['evaluations' => array_map(static fn(bool $d) => ['decision' => $d], $answers)]);
    }
}
