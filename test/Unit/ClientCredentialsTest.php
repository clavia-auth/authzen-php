<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Unit;

use Clavia\AuthZen\Credentials\ClientAuthentication;
use Clavia\AuthZen\Credentials\ClientCredentials;
use Clavia\AuthZen\Credentials\NoCredentials;
use Clavia\AuthZen\Credentials\StaticCredentials;
use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Exception\TokenUnavailable;
use Clavia\AuthZen\Test\Support\ArrayCache;
use Clavia\AuthZen\Test\Support\FakeHttpClient;
use Clavia\AuthZen\Test\Support\FrozenClock;
use Clavia\AuthZen\Test\Support\NetworkFailure;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Request;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

use function array_values;
use function base64_encode;
use function parse_str;

/**
 * An access token for the decision point, by the client credentials grant (RFC 6749 §4.4), kept until
 * shortly before it expires.
 */
final class ClientCredentialsTest extends TestCase
{
    private const string TOKEN_ENDPOINT = 'https://auth.example.com/oauth2/token';

    private FakeHttpClient $http;

    private FrozenClock $clock;

    private ArrayCache $cache;

    #[\Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->clock = new FrozenClock();
        $this->cache = new ArrayCache($this->clock);
    }

    public function testTheTokenIsAskedForWithTheGrantTheAudienceAndTheScope(): void
    {
        $this->http->willAnswer(self::token('mF_9.B5f-4.1JqM'));

        $authorization = $this->credentials(
            audience: 'https://management.example.com/access',
            scope: 'evaluate:access search:access',
        )->authorization();

        self::assertSame('Bearer mF_9.B5f-4.1JqM', $authorization);
        $request = $this->http->last();
        self::assertSame(RequestMethodInterface::METHOD_POST, $request->getMethod());
        self::assertSame(self::TOKEN_ENDPOINT, (string) $request->getUri());
        self::assertSame('application/x-www-form-urlencoded', $request->getHeaderLine('Content-Type'));
        parse_str((string) $request->getBody(), $form);
        self::assertSame([
            'grant_type' => 'client_credentials',
            'scope' => 'evaluate:access search:access',
            'audience' => 'https://management.example.com/access',
        ], $form);
    }

    public function testTheClientAuthenticatesWithHttpBasicEachPartFormEncodedFirst(): void
    {
        // RFC 6749 §2.3.1: the identifier and the secret are form-encoded before they are joined.
        $this->http->willAnswer(self::token('t'));

        $this->credentials(clientId: 'reports:api', clientSecret: 's3cr+t %')->authorization();

        self::assertSame(
            'Basic ' . base64_encode('reports%3Aapi:s3cr%2Bt+%25'),
            $this->http->last()->getHeaderLine('Authorization'),
        );
        self::assertStringNotContainsString('client_secret', (string) $this->http->last()->getBody());
    }

    public function testTheClientMayAuthenticateInTheBody(): void
    {
        $this->http->willAnswer(self::token('t'));

        $this->credentials(authentication: ClientAuthentication::SecretPost, resource: 'https://pdp.example.com')
            ->authorization();

        self::assertFalse($this->http->last()->hasHeader('Authorization'));
        parse_str((string) $this->http->last()->getBody(), $form);
        self::assertSame('reports-api', $form['client_id'] ?? null);
        self::assertSame('secret', $form['client_secret'] ?? null);
        self::assertSame('https://pdp.example.com', $form['resource'] ?? null);
    }

    public function testATokenIsKeptUntilShortlyBeforeItExpires(): void
    {
        $this->http->willAnswer(self::token('first', 300), self::token('second', 300));
        $credentials = $this->credentials();

        $credentials->authorization();
        $this->clock->advance(269);
        self::assertSame('Bearer first', $credentials->authorization());
        self::assertCount(1, $this->http->requests);

        $this->clock->advance(1);
        self::assertSame('Bearer second', $credentials->authorization(), 'Thirty seconds before its expiry.');
        self::assertCount(2, $this->http->requests);
    }

    public function testProcessesShareTheTokenThroughTheCache(): void
    {
        $this->http->willAnswer(self::token('shared', 3600));
        $this->credentials()->authorization();

        self::assertSame('Bearer shared', $this->credentials()->authorization());
        self::assertCount(1, $this->http->requests);
        self::assertSame([3570], array_values($this->cache->ttls));
    }

    public function testTheCacheIsKeyedByWhatTheTokenIsFor(): void
    {
        $this->http->willAnswer(self::token('evaluate'), self::token('search'));
        $this->credentials(scope: 'evaluate:access')->authorization();

        self::assertSame('Bearer search', $this->credentials(scope: 'search:access')->authorization());
        self::assertSame('Bearer evaluate', $this->credentials(scope: 'evaluate:access')->authorization());
    }

    public function testATokenWhoseLifetimeIsNotStatedIsKeptAMinute(): void
    {
        $this->http->willAnswer(
            FakeHttpClient::json(['access_token' => 'a', 'token_type' => 'Bearer']),
            self::token('b'),
        );
        $credentials = $this->credentials();

        $credentials->authorization();
        $this->clock->advance(60);

        self::assertSame('Bearer b', $credentials->authorization());
    }

    public function testRenewingForgetsTheTokenHereAndInTheCache(): void
    {
        $this->http->willAnswer(self::token('refused'), self::token('fresh'));
        $credentials = $this->credentials();
        $credentials->authorization();

        self::assertTrue($credentials->renew());
        self::assertSame('Bearer fresh', $this->credentials()->authorization());
    }

    public function testATokenTypeIsCaseInsensitive(): void
    {
        $this->http->willAnswer(
            FakeHttpClient::json(['access_token' => 'a', 'token_type' => 'bearer', 'expires_in' => 60]),
        );

        self::assertSame('Bearer a', $this->credentials()->authorization());
    }

    /** @return iterable<string, array{ResponseInterface|NetworkFailure, string}> */
    public static function failures(): iterable
    {
        yield 'a refused client' => [
            FakeHttpClient::json(
                ['error' => 'invalid_client', 'error_description' => 'No.'],
                StatusCodeInterface::STATUS_UNAUTHORIZED,
            ),
            'refused the client with 401 (invalid_client)',
        ];
        yield 'an error code that is not one' => [
            FakeHttpClient::json(['error' => "in\"valid"], StatusCodeInterface::STATUS_BAD_REQUEST),
            'refused the client with 400.',
        ];
        yield 'a server failure' => [
            new Response(StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE),
            'refused the client with 503.',
        ];
        yield 'no access token' => [FakeHttpClient::json(['token_type' => 'Bearer']), 'no string "access_token"'];
        yield 'not JSON' => [new Response(StatusCodeInterface::STATUS_OK, [], 'token=abc'), 'not JSON'];
        yield 'a DPoP-bound token' => [
            FakeHttpClient::json(['access_token' => 'a', 'token_type' => 'DPoP', 'expires_in' => 60]),
            'not a bearer token',
        ];
        yield 'a token a header cannot carry' => [
            FakeHttpClient::json(['access_token' => "a\r\nX-Injected: 1", 'token_type' => 'Bearer']),
            'a header cannot carry',
        ];
        yield 'a negative lifetime' => [
            FakeHttpClient::json(['access_token' => 'a', 'token_type' => 'Bearer', 'expires_in' => -1]),
            'not a non-negative integer',
        ];
        yield 'an unreachable server' => [
            new NetworkFailure(new Request(RequestMethodInterface::METHOD_POST, self::TOKEN_ENDPOINT)),
            'cannot be reached',
        ];
    }

    #[DataProvider('failures')]
    public function testNoTokenMeansNoDecision(ResponseInterface|NetworkFailure $answer, string $message): void
    {
        $this->http->willAnswer($answer);

        $this->expectException(TokenUnavailable::class);
        $this->expectExceptionMessage($message);

        $this->credentials()->authorization();
    }

    public function testTheTokenEndpointIsAnHttpsUrl(): void
    {
        $this->expectException(InvalidValue::class);

        new ClientCredentials(
            'http://auth.example.com/oauth2/token',
            'reports-api',
            'secret',
            $this->http,
            new Psr17Factory(),
            new Psr17Factory(),
        );
    }

    public function testStaticCredentialsAreSentAsGivenAndCannotBeRenewed(): void
    {
        self::assertSame('Bearer abc.DEF-_~+/=', StaticCredentials::bearer('abc.DEF-_~+/=')->authorization());
        self::assertSame('Basic dXNlcjpwYXNz', StaticCredentials::header('Basic dXNlcjpwYXNz')->authorization());
        self::assertFalse(StaticCredentials::bearer('abc')->renew());
        self::assertNull((new NoCredentials())->authorization());
        self::assertFalse((new NoCredentials())->renew());

        $this->expectException(InvalidValue::class);
        StaticCredentials::header("key\r\nX-Injected: 1");
    }

    private function credentials(
        string $clientId = 'reports-api',
        string $clientSecret = 'secret',
        ?string $audience = null,
        ?string $resource = null,
        ?string $scope = null,
        ClientAuthentication $authentication = ClientAuthentication::SecretBasic,
    ): ClientCredentials {
        return new ClientCredentials(
            self::TOKEN_ENDPOINT,
            $clientId,
            $clientSecret,
            $this->http,
            new Psr17Factory(),
            new Psr17Factory(),
            cache: $this->cache,
            audience: $audience,
            resource: $resource,
            scope: $scope,
            authentication: $authentication,
            clock: $this->clock,
        );
    }

    private static function token(string $accessToken, int $expiresIn = 86400): ResponseInterface
    {
        return FakeHttpClient::json(
            ['access_token' => $accessToken, 'token_type' => 'Bearer', 'expires_in' => $expiresIn],
        );
    }
}
