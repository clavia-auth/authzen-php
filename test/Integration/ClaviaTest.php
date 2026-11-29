<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Integration;

use Clavia\AuthZen\Action;
use Clavia\AuthZen\Credentials\ClientCredentials;
use Clavia\AuthZen\Decision;
use Clavia\AuthZen\Discovery;
use Clavia\AuthZen\Evaluation;
use Clavia\AuthZen\Evaluations;
use Clavia\AuthZen\EvaluationsSemantic;
use Clavia\AuthZen\Exception\RequestRejected;
use Clavia\AuthZen\HttpAuthZenClient;
use Clavia\AuthZen\Middleware\AttributeResource;
use Clavia\AuthZen\Middleware\AuthZenMiddleware;
use Clavia\AuthZen\Middleware\MethodAction;
use Clavia\AuthZen\Middleware\ProblemResponder;
use Clavia\AuthZen\Middleware\TokenSubject;
use Clavia\AuthZen\Operation;
use Clavia\AuthZen\PartialEvaluation;
use Clavia\AuthZen\Resource;
use Clavia\AuthZen\Search\ActionSearch;
use Clavia\AuthZen\Search\Page;
use Clavia\AuthZen\Search\ResourceSearch;
use Clavia\AuthZen\Search\SubjectSearch;
use Clavia\AuthZen\Subject;
use Clavia\AuthZen\Test\Support\ArrayCache;
use Clavia\AuthZen\Test\Support\RecordingHandler;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\ServerRequest;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function array_map;
use function array_push;
use function array_values;
use function bin2hex;
use function getenv;
use function is_string;
use function random_bytes;
use function rtrim;
use function sprintf;

/**
 * The client and the middleware against a real Clavia, its Authorization API answered by OpenFGA.
 *
 * Skipped unless `CLAVIA_AUTHZEN_PDP` names the deployment's management host. What it needs there is in
 * `CONTRIBUTING.md`: an API whose model is `clavia-model.json`, a machine client speaking for it with
 * `evaluate:access search:access write:relationships`, and an active account. Each test writes the
 * relationships it needs on documents of its own, and deletes them.
 */
final class ClaviaTest extends TestCase
{
    private HttpAuthZenClient $client;

    private ClientCredentials $credentials;

    private Client $http;

    private HttpFactory $factory;

    private string $pdp;

    private string $user;

    private string $clientId;

    /** @var list<array{string, string, string, string}> */
    private array $written = [];

    #[\Override]
    protected function setUp(): void
    {
        $pdp = getenv('CLAVIA_AUTHZEN_PDP');
        if (!is_string($pdp) || $pdp === '') {
            self::markTestSkipped('CLAVIA_AUTHZEN_PDP names no Clavia to test against.');
        }
        $this->pdp = $pdp;
        $this->user = self::env('CLAVIA_AUTHZEN_USER');
        $this->clientId = self::env('CLAVIA_AUTHZEN_CLIENT_ID');
        $this->factory = new HttpFactory();
        $this->http = new Client([
            RequestOptions::TIMEOUT => 2,
            RequestOptions::CONNECT_TIMEOUT => 2,
            RequestOptions::ALLOW_REDIRECTS => false,
            RequestOptions::HTTP_ERRORS => false,
            RequestOptions::VERIFY => self::caBundle(),
        ]);
        $this->credentials = new ClientCredentials(
            self::env('CLAVIA_AUTHZEN_TOKEN_ENDPOINT'),
            $this->clientId,
            self::env('CLAVIA_AUTHZEN_CLIENT_SECRET'),
            $this->http,
            $this->factory,
            $this->factory,
            cache: new ArrayCache(),
            audience: rtrim($pdp, '/') . '/access',
            scope: 'evaluate:access search:access write:relationships',
        );
        $this->client = HttpAuthZenClient::discover(
            $pdp,
            $this->http,
            $this->factory,
            $this->credentials,
            new ArrayCache(),
        );
    }

    #[\Override]
    protected function tearDown(): void
    {
        if ($this->written !== []) {
            $this->relationships('deletes', $this->written);
        }
    }

    public function testDiscoveryReadsClaviasMetadata(): void
    {
        $metadata = (new Discovery($this->pdp, $this->http, $this->factory))->metadata();

        self::assertSame($this->pdp, $metadata->policyDecisionPoint);
        foreach (Operation::cases() as $operation) {
            self::assertTrue($metadata->offers($operation), $operation->name);
        }
    }

    public function testAnOwnerMayViewThroughComputedRelationsAndOthersMayNot(): void
    {
        [$mine, $other] = [self::document(), self::document()];
        $this->write([$mine, 'owner', 'user', $this->user]);

        self::assertTrue($this->client->evaluate($this->ask('viewer', $mine))->isPermitted());
        $denial = $this->client->evaluate($this->ask('viewer', $other));
        self::assertFalse($denial->isPermitted());
        self::assertSame(['reason' => 'no_relation'], $denial->context, 'The test API turns reasons on.');
    }

    public function testABatchStopsAtTheFirstDenial(): void
    {
        $document = self::document();
        $this->write([$document, 'editor', 'user', $this->user]);

        $decisions = $this->client->evaluations(Evaluations::sharing(
            [
                PartialEvaluation::of(action: Action::named('viewer')),
                PartialEvaluation::of(action: Action::named('owner')),
                PartialEvaluation::of(action: Action::named('editor')),
            ],
            subject: Subject::of('user', $this->user),
            resource: Resource::of('document', $document),
            semantic: EvaluationsSemantic::DenyOnFirstDeny,
        ));

        self::assertSame([true, false], array_map(static fn(Decision $d): bool => $d->decision, $decisions->decisions));
        self::assertFalse($decisions->allPermitted());
    }

    public function testAnApplicationIsASubjectToo(): void
    {
        $document = self::document();
        $this->write([$document, 'viewer', 'client', $this->clientId]);

        $evaluation = Evaluation::of(
            Subject::of('client', $this->clientId),
            Action::named('viewer'),
            Resource::of('document', $document),
        );

        self::assertTrue($this->client->evaluate($evaluation)->isPermitted());
    }

    public function testTheThreeSearches(): void
    {
        $document = self::document();
        $this->write([$document, 'owner', 'user', $this->user]);
        $ada = Subject::of('user', $this->user);

        $resources = $this->client->searchResources(
            ResourceSearch::of($ada, Action::named('owner'), 'document', page: Page::of(1000)),
        );
        $subjects = $this->client->searchSubjects(
            SubjectSearch::of('user', Action::named('viewer'), Resource::of('document', $document)),
        );
        $actions = $this->client->searchActions(ActionSearch::of($ada, Resource::of('document', $document)));

        self::assertContains($document, array_map(static fn(Resource $r): string => $r->id, $resources->results));
        self::assertSame([$this->user], array_map(static fn(Subject $s): string => $s->id, $subjects->results));
        self::assertEqualsCanonicalizing(
            ['owner', 'editor', 'viewer'],
            array_map(static fn(Action $a): string => $a->name, $actions->results),
        );
    }

    public function testAQuestionTheModelCannotAskIsRejected(): void
    {
        $this->expectException(RequestRejected::class);
        $this->expectExceptionCode(StatusCodeInterface::STATUS_BAD_REQUEST);

        $this->client->evaluate(
            Evaluation::of(Subject::of('user', $this->user), Action::named('viewer'), Resource::of('folder', 'x')),
        );
    }

    public function testTheMiddlewareProtectsARoute(): void
    {
        [$mine, $other] = [self::document(), self::document()];
        $this->write([$mine, 'viewer', 'user', $this->user]);
        $middleware = new AuthZenMiddleware(
            $this->client,
            new ProblemResponder($this->factory, $this->factory),
            subject: TokenSubject::fromClaims(),
            action: MethodAction::map(
                [RequestMethodInterface::METHOD_GET => 'viewer', RequestMethodInterface::METHOD_PUT => 'editor'],
            ),
            resource: new AttributeResource('document'),
        );
        $handler = new RecordingHandler();
        $request = fn(string $method, string $document): ServerRequestInterface
            => (new ServerRequest($method, 'https://api.example.com/documents/' . $document))
                ->withAttribute('token_claims', ['sub' => $this->user, 'client_id' => 'spa'])
                ->withAttribute('id', $document);

        self::assertSame(
            StatusCodeInterface::STATUS_OK,
            $middleware->process($request(RequestMethodInterface::METHOD_GET, $mine), $handler)->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $middleware->process($request(RequestMethodInterface::METHOD_GET, $other), $handler)->getStatusCode(),
        );
        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $middleware->process($request(RequestMethodInterface::METHOD_PUT, $mine), $handler)->getStatusCode(),
            'Not an editor.',
        );
        self::assertCount(1, $handler->handled);
    }

    private function ask(string $action, string $document): Evaluation
    {
        return Evaluation::of(
            Subject::of('user', $this->user),
            Action::named($action),
            Resource::of('document', $document),
        );
    }

    /** @param array{string, string, string, string} ...$tuples document, relation, subject type, subject id */
    private function write(array ...$tuples): void
    {
        $this->relationships('writes', array_values($tuples));
        array_push($this->written, ...array_values($tuples));
    }

    /** @param list<array{string, string, string, string}> $tuples */
    private function relationships(string $change, array $tuples): void
    {
        $body = [$change => array_map(static fn(array $t): array => [
            'resource' => ['type' => 'document', 'id' => $t[0]],
            'relation' => $t[1],
            'subject' => ['type' => $t[2], 'id' => $t[3]],
        ], $tuples)];
        $response = $this->http->post(rtrim($this->pdp, '/') . '/access/v1/relationships', [
            RequestOptions::HEADERS => ['Authorization' => $this->credentials->authorization()],
            RequestOptions::JSON => $body,
        ]);
        self::assertSame(
            StatusCodeInterface::STATUS_NO_CONTENT,
            $response->getStatusCode(),
            (string) $response->getBody(),
        );
    }

    /** The CA bundle to verify Clavia's certificate with (mkcert's, in development), or the system's. */
    private static function caBundle(): string|bool
    {
        $bundle = getenv('CLAVIA_AUTHZEN_CA_BUNDLE');

        return is_string($bundle) && $bundle !== '' ? $bundle : true;
    }

    private static function document(): string
    {
        return 'authzen-php-' . bin2hex(random_bytes(8));
    }

    private static function env(string $name): string
    {
        $value = getenv($name);
        if (!is_string($value) || $value === '') {
            self::fail(sprintf('%s is required when CLAVIA_AUTHZEN_PDP is set.', $name));
        }

        return $value;
    }
}
