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
use Clavia\AuthZen\Credentials\StaticCredentials;
use Clavia\AuthZen\Decision;
use Clavia\AuthZen\HttpAuthZenClient;
use Clavia\AuthZen\Metadata;
use Clavia\AuthZen\Middleware\AttributeResource;
use Clavia\AuthZen\Middleware\AuthZenMiddleware;
use Clavia\AuthZen\Middleware\MethodAction;
use Clavia\AuthZen\Middleware\ProblemResponder;
use Clavia\AuthZen\Middleware\TokenSubject;
use Clavia\AuthZen\Middleware\Unresolvable;
use Clavia\AuthZen\Resource;
use Clavia\AuthZen\Subject;
use Clavia\AuthZen\Test\Support\FakeHttpClient;
use Clavia\AuthZen\Test\Support\NetworkFailure;
use Clavia\AuthZen\Test\Support\RecordingHandler;
use Clavia\AuthZen\Test\Support\RecordingLogger;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Request;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function json_decode;
use function str_repeat;
use function strlen;
use function strtolower;

/**
 * The policy enforcement point: only `true` reaches the handler; a denial is `403`, no decision `503`.
 */
final class AuthZenMiddlewareTest extends TestCase
{
    private const string ADA = '3f8e2d1c-5b4a-4c9e-8d7f-6a5b4c3d2e1f';

    private FakeHttpClient $http;

    private RecordingHandler $handler;

    private RecordingLogger $logger;

    #[\Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->handler = new RecordingHandler();
        $this->logger = new RecordingLogger();
    }

    public function testAPermittedRequestReachesTheHandlerWithItsDecision(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(['decision' => true, 'context' => ['obligation' => 'watermark']]));

        $response = $this->process(self::request());

        self::assertSame(StatusCodeInterface::STATUS_OK, $response->getStatusCode());
        self::assertCount(1, $this->handler->handled);
        $decision = $this->handler->handled[0]->getAttribute(Decision::class);
        self::assertInstanceOf(Decision::class, $decision);
        self::assertSame(['obligation' => 'watermark'], $decision->context);
        self::assertEquals(
            json_decode('{"subject":{"type":"user","id":"' . self::ADA . '"},"action":{"name":"viewer"},'
                . '"resource":{"type":"document","id":"q3-report"}}'),
            $this->http->lastJson(),
        );
    }

    public function testADeniedRequestIsForbiddenAndNeverHandled(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(['decision' => false, 'context' => ['reason' => 'no_relation']]));

        $response = $this->process(self::request());

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $response->getStatusCode());
        self::assertSame([], $this->handler->handled);
        self::assertSame('application/problem+json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame(
            [
                'type' => 'about:blank',
                'title' => 'Forbidden',
                'status' => StatusCodeInterface::STATUS_FORBIDDEN,
                'detail' => 'This request is not permitted.',
            ],
            json_decode((string) $response->getBody(), true),
        );
        self::assertStringNotContainsString(
            'no_relation',
            (string) $response->getBody(),
            'The decision\'s context is the API\'s.',
        );
    }

    /** @return iterable<string, array{ResponseInterface|\Closure(): NetworkFailure}> */
    public static function failures(): iterable
    {
        yield 'a timeout' => [
            static fn(): NetworkFailure => new NetworkFailure(
                new Request(RequestMethodInterface::METHOD_POST, 'https://pdp.example.com'),
            ),
        ];
        yield 'a failing decision point' => [new Response(StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR)];
        yield 'the decision engine unavailable' => [new Response(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE)];
        yield 'a question refused' => [new Response(StatusCodeInterface::STATUS_BAD_REQUEST)];
        yield 'credentials refused' => [new Response(StatusCodeInterface::STATUS_UNAUTHORIZED)];
        yield 'nonsense' => [FakeHttpClient::json(['decision' => 'yes'])];
    }

    /** @param ResponseInterface|\Closure(): NetworkFailure $answer */
    #[DataProvider('failures')]
    public function testNoDecisionIsServiceUnavailableNeverAPassThrough(ResponseInterface|\Closure $answer): void
    {
        $this->http->willAnswer($answer instanceof ResponseInterface ? $answer : $answer());

        $response = $this->process(self::request());

        self::assertSame(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE, $response->getStatusCode());
        self::assertSame([], $this->handler->handled);
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame(['error'], $this->logger->levels());
    }

    /** @return iterable<string, array{ServerRequestInterface}> */
    public static function unaskable(): iterable
    {
        yield 'no authenticated subject' => [self::request()->withoutAttribute('token_claims')];
        yield 'claims without sub nor client_id' => [self::request()->withAttribute('token_claims', ['scope' => 'x'])];
        yield 'a method no action stands for' => [self::request(RequestMethodInterface::METHOD_PATCH)];
        yield 'no resource identifier' => [self::request()->withoutAttribute('id')];
    }

    #[DataProvider('unaskable')]
    public function testARequestNoQuestionCanBeAskedOfIsForbiddenWithoutAsking(ServerRequestInterface $request): void
    {
        $response = $this->process($request);

        self::assertSame(StatusCodeInterface::STATUS_FORBIDDEN, $response->getStatusCode());
        self::assertSame([], $this->http->requests);
        self::assertSame([], $this->handler->handled);
        self::assertSame(['notice'], $this->logger->levels());
    }

    public function testAnApplicationActingForItselfIsAClientSubject(): void
    {
        // Clavia's machine tokens have no `sub`; RFC 9068 §2.2 has one say its client's identifier.
        $this->http->willAnswer(FakeHttpClient::json(['decision' => true]), FakeHttpClient::json(['decision' => true]));

        $this->process(self::request()->withAttribute('token_claims', ['client_id' => 'reports-job']));
        $sent = $this->http->lastJson();
        $this->process(
            self::request()->withAttribute(
                'token_claims',
                (object) ['sub' => 'reports-job', 'client_id' => 'reports-job'],
            ),
        );

        self::assertEquals((object) ['type' => 'client', 'id' => 'reports-job'], self::member($sent, 'subject'));
        self::assertEquals(
            (object) ['type' => 'client', 'id' => 'reports-job'],
            self::member($this->http->lastJson(), 'subject'),
        );
    }

    public function testAPersonActingThroughAnApplicationIsAUserSubject(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(['decision' => true]));

        $this->process(
            self::request()->withAttribute(
                'token_claims',
                new \ArrayObject(['sub' => self::ADA, 'client_id' => 'spa']),
            ),
        );

        self::assertEquals(
            (object) ['type' => 'user', 'id' => self::ADA],
            self::member($this->http->lastJson(), 'subject'),
        );
    }

    public function testTheSubjectMayComeFromLeaguesAttributes(): void
    {
        $request = (new ServerRequest(RequestMethodInterface::METHOD_GET, '/'))
            ->withAttribute('oauth_user_id', '')
            ->withAttribute('oauth_client_id', 'job');

        self::assertEquals(Subject::of('client', 'job'), TokenSubject::fromAttributes()->subject($request));
        self::assertEquals(
            Subject::of('user', 'ada'),
            TokenSubject::fromAttributes()->subject($request->withAttribute('oauth_user_id', 'ada')),
        );
    }

    public function testResolversMayBeClosuresAndTheContextIsSent(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(['decision' => true]));
        $middleware = new AuthZenMiddleware(
            $this->client(),
            new ProblemResponder(new Psr17Factory(), new Psr17Factory()),
            subject: static fn(ServerRequestInterface $r): Subject => Subject::of('user', 'alice@example.com'),
            action: Action::named('can_read'),
            resource: static fn(ServerRequestInterface $r): Resource => Resource::of('todo', $r->getUri()->getPath()),
            context: static fn(
                ServerRequestInterface $r,
            ): array => ['ip' => $r->getServerParams()['REMOTE_ADDR'] ?? null],
        );

        $middleware->process(
            new ServerRequest(
                RequestMethodInterface::METHOD_GET,
                '/1',
                [],
                null,
                '1.1',
                ['REMOTE_ADDR' => '192.0.2.1'],
            ),
            $this->handler,
        );

        self::assertEquals(
            json_decode('{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"can_read"},'
                . '"resource":{"type":"todo","id":"/1"},"context":{"ip":"192.0.2.1"}}'),
            $this->http->lastJson(),
        );
    }

    public function testAClosureThatCannotResolveRefusesWithoutAsking(): void
    {
        $middleware = new AuthZenMiddleware(
            $this->client(),
            new ProblemResponder(new Psr17Factory(), new Psr17Factory()),
            subject: static function (ServerRequestInterface $r): Subject {
                throw new Unresolvable('Nobody.');
            },
            action: Action::named('can_read'),
            resource: new AttributeResource('todo'),
        );

        self::assertSame(
            StatusCodeInterface::STATUS_FORBIDDEN,
            $middleware->process(self::request(), $this->handler)->getStatusCode(),
        );
        self::assertSame([], $this->http->requests);
    }

    public function testTheIncomingRequestIdIsPassedOnOrOneMade(): void
    {
        $this->http->willAnswer(
            FakeHttpClient::json(['decision' => true]),
            FakeHttpClient::json(['decision' => true]),
            FakeHttpClient::json(['decision' => true]),
        );

        $this->process(self::request()->withHeader('X-Request-ID', 'bfe9eb29-ab87-4ca3-be83-a1d5d8305716'));
        self::assertSame('bfe9eb29-ab87-4ca3-be83-a1d5d8305716', $this->http->last()->getHeaderLine('X-Request-ID'));

        $this->process(self::request());
        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D',
            $this->http->last()->getHeaderLine('X-Request-ID'),
        );

        $this->process(self::request()->withHeader('X-Request-ID', str_repeat('a', 201)));
        self::assertSame(36, strlen($this->http->last()->getHeaderLine('X-Request-ID')), 'Too long: replaced.');
    }

    public function testMethodsMapToActionsWhateverTheirCase(): void
    {
        $actions = MethodAction::map(
            [
                strtolower(RequestMethodInterface::METHOD_GET) => 'viewer',
                RequestMethodInterface::METHOD_DELETE => 'owner',
            ],
        );

        self::assertSame('viewer', $actions->action(new ServerRequest(RequestMethodInterface::METHOD_GET, '/'))->name);
        self::assertSame(
            'owner',
            $actions->action(new ServerRequest(strtolower(RequestMethodInterface::METHOD_DELETE), '/'))->name,
        );
        $this->expectException(Unresolvable::class);
        $actions->action(new ServerRequest(RequestMethodInterface::METHOD_HEAD, '/'));
    }

    public function testAnIntegerRouteParameterIdentifiesAResource(): void
    {
        $request = (new ServerRequest(RequestMethodInterface::METHOD_GET, '/invoices/42'))
            ->withAttribute('invoice', 42);

        $resource = (new AttributeResource('invoice', 'invoice'))->resource($request);

        self::assertEquals(Resource::of('invoice', '42'), $resource);
    }

    private function process(ServerRequestInterface $request): ResponseInterface
    {
        $middleware = new AuthZenMiddleware(
            $this->client(),
            new ProblemResponder(new Psr17Factory(), new Psr17Factory()),
            subject: TokenSubject::fromClaims(),
            action: MethodAction::map(
                [RequestMethodInterface::METHOD_GET => 'viewer', RequestMethodInterface::METHOD_PUT => 'editor'],
            ),
            resource: new AttributeResource('document'),
            logger: $this->logger,
        );

        return $middleware->process($request, $this->handler);
    }

    private function client(): HttpAuthZenClient
    {
        return new HttpAuthZenClient(
            Metadata::defaults('https://pdp.example.com'),
            $this->http,
            new Psr17Factory(),
            new Psr17Factory(),
            StaticCredentials::bearer('token'),
        );
    }

    private static function request(string $method = RequestMethodInterface::METHOD_GET): ServerRequestInterface
    {
        return (new ServerRequest($method, 'https://api.example.com/documents/q3-report'))
            ->withAttribute('token_claims', ['sub' => self::ADA, 'client_id' => 'reports-spa', 'scope' => 'read'])
            ->withAttribute('id', 'q3-report');
    }

    private static function member(\stdClass $json, string $name): mixed
    {
        return $json->{$name} ?? null;
    }
}
