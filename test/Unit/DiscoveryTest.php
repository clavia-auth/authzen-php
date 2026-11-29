<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Unit;

use Clavia\AuthZen\Discovery;
use Clavia\AuthZen\Exception\DecisionPointUnavailable;
use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Exception\UnsupportedOperation;
use Clavia\AuthZen\Metadata;
use Clavia\AuthZen\Operation;
use Clavia\AuthZen\Test\Support\ArrayCache;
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

use function array_values;

/**
 * The decision point's metadata (AuthZEN 1.0 §9): where it is, what it must say, how long it is kept.
 */
final class DiscoveryTest extends TestCase
{
    private const string PDP = 'https://management.example.com';

    /** Clavia's own document, from its Authorization API's OpenAPI description. */
    private const array CLAVIA = [
        'policy_decision_point' => 'https://management.example.com',
        'access_evaluation_endpoint' => 'https://management.example.com/access/v1/evaluation',
        'access_evaluations_endpoint' => 'https://management.example.com/access/v1/evaluations',
        'search_subject_endpoint' => 'https://management.example.com/access/v1/search/subject',
        'search_resource_endpoint' => 'https://management.example.com/access/v1/search/resource',
        'search_action_endpoint' => 'https://management.example.com/access/v1/search/action',
        'search_max_results' => 1000,
    ];

    private FakeHttpClient $http;

    private ArrayCache $cache;

    #[\Override]
    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
        $this->cache = new ArrayCache();
    }

    /** @return iterable<string, array{string, string}> */
    public static function wellKnownUrls(): iterable
    {
        yield 'a host' => ['https://pdp.example.com', 'https://pdp.example.com/.well-known/authzen-configuration'];
        yield 'a host and a slash' => [
            'https://pdp.example.com/',
            'https://pdp.example.com/.well-known/authzen-configuration',
        ];
        yield 'a tenant (§9.2)' => [
            'https://pdp.example.com/tenant1',
            'https://pdp.example.com/.well-known/authzen-configuration/tenant1',
        ];
        yield 'a port' => [
            'https://pdp.example.com:8443',
            'https://pdp.example.com:8443/.well-known/authzen-configuration',
        ];
    }

    #[DataProvider('wellKnownUrls')]
    public function testTheWellKnownPathGoesBetweenTheHostAndThePath(string $identifier, string $url): void
    {
        self::assertSame($url, Metadata::wellKnownUrl($identifier));
    }

    /** @return iterable<string, array{string}> */
    public static function invalidIdentifiers(): iterable
    {
        yield 'plain HTTP' => ['http://pdp.example.com'];
        yield 'a query' => ['https://pdp.example.com/?tenant=1'];
        yield 'a fragment' => ['https://pdp.example.com/#x'];
        yield 'no host' => ['https:///path'];
        yield 'credentials' => ['https://user:secret@pdp.example.com'];
        yield 'not a URL' => ['pdp.example.com'];
    }

    #[DataProvider('invalidIdentifiers')]
    public function testAnIdentifierIsAnHttpsUrlWithoutQueryOrFragment(string $identifier): void
    {
        $this->expectException(InvalidValue::class);

        new Discovery($identifier, $this->http, new Psr17Factory());
    }

    public function testTheMetadataIsFetchedOnFirstUseAndKept(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(self::CLAVIA));
        $discovery = new Discovery(self::PDP, $this->http, new Psr17Factory(), $this->cache);

        self::assertSame([], $this->http->requests, 'Nothing is fetched on construction.');
        $metadata = $discovery->metadata();
        $discovery->metadata();

        self::assertCount(1, $this->http->requests);
        self::assertSame(RequestMethodInterface::METHOD_GET, $this->http->last()->getMethod());
        self::assertSame(self::PDP . '/.well-known/authzen-configuration', (string) $this->http->last()->getUri());
        self::assertSame(self::CLAVIA['access_evaluations_endpoint'], $metadata->endpoint(Operation::Evaluations));
        self::assertSame(1000, $metadata->document['search_max_results'], 'Members not understood are kept.');
        self::assertSame([3600], array_values($this->cache->ttls), 'An hour by default.');
    }

    public function testAnotherProcessReadsTheMetadataFromTheCache(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(self::CLAVIA));
        (new Discovery(self::PDP, $this->http, new Psr17Factory(), $this->cache))->metadata();

        $metadata = (new Discovery(self::PDP, $this->http, new Psr17Factory(), $this->cache))->metadata();

        self::assertCount(1, $this->http->requests);
        self::assertSame(self::CLAVIA['access_evaluation_endpoint'], $metadata->endpoint(Operation::Evaluation));
    }

    public function testACacheEntryThatIsNotTheDocumentIsFetchedAgain(): void
    {
        $this->http->willAnswer(FakeHttpClient::json(self::CLAVIA));
        $discovery = new Discovery(self::PDP, $this->http, new Psr17Factory(), $this->cache);
        $discovery->metadata();
        foreach ($this->cache->keys() as $key) {
            $this->cache->set($key, '{"policy_decision_point": "https://evil.example.com"}');
        }
        $this->http->willAnswer(FakeHttpClient::json(self::CLAVIA));

        (new Discovery(self::PDP, $this->http, new Psr17Factory(), $this->cache))->metadata();

        self::assertCount(2, $this->http->requests);
    }

    public function testMetadataNamingAnotherDecisionPointIsNotUsedNorCached(): void
    {
        // §9.2.3: the identifier returned must be identical to the one the URL was made from.
        $this->http->willAnswer(
            FakeHttpClient::json(['policy_decision_point' => 'https://management.example.com/'] + self::CLAVIA),
        );

        try {
            (new Discovery(self::PDP, $this->http, new Psr17Factory(), $this->cache))->metadata();
            self::fail('The metadata of another decision point was used.');
        } catch (DecisionPointUnavailable $e) {
            self::assertStringContainsString('another decision point', $e->getMessage());
        }
        self::assertSame([], $this->cache->keys());
    }

    /** @return iterable<string, array{ResponseInterface}> */
    public static function unusableAnswers(): iterable
    {
        yield 'not found' => [new Response(StatusCodeInterface::STATUS_NOT_FOUND)];
        yield 'a failure' => [new Response(StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR)];
        yield 'a redirect' => [
            new Response(StatusCodeInterface::STATUS_FOUND, ['Location' => 'https://elsewhere.example.com/']),
        ];
        yield 'not JSON' => [new Response(StatusCodeInterface::STATUS_OK, [], '<html></html>')];
        yield 'a JSON array' => [new Response(StatusCodeInterface::STATUS_OK, [], '[]')];
        yield 'no evaluation endpoint' => [FakeHttpClient::json(['policy_decision_point' => self::PDP])];
        yield 'an endpoint over HTTP' => [FakeHttpClient::json(
            ['access_evaluation_endpoint' => 'http://management.example.com/access/v1/evaluation'] + self::CLAVIA,
        )];
        yield 'an endpoint that is not a string' => [
            FakeHttpClient::json(['search_action_endpoint' => true] + self::CLAVIA),
        ];
    }

    #[DataProvider('unusableAnswers')]
    public function testAnAnswerThatIsNotMetadataLeavesTheDecisionPointUnavailable(ResponseInterface $answer): void
    {
        $this->http->willAnswer($answer);

        $this->expectException(DecisionPointUnavailable::class);

        (new Discovery(self::PDP, $this->http, new Psr17Factory()))->metadata();
    }

    public function testAnUnreachableDecisionPointIsUnavailable(): void
    {
        $this->http->willAnswer(new NetworkFailure(new Request(RequestMethodInterface::METHOD_GET, self::PDP)));

        $this->expectException(DecisionPointUnavailable::class);

        (new Discovery(self::PDP, $this->http, new Psr17Factory()))->metadata();
    }

    public function testAnApiTheMetadataDoesNotNameIsNotOffered(): void
    {
        // §9.1.1: the absence of a parameter is enough to know the decision point will not answer.
        $this->http->willAnswer(FakeHttpClient::json([
            'policy_decision_point' => self::PDP,
            'access_evaluation_endpoint' => self::PDP . '/access/v1/evaluation',
        ]));
        $metadata = (new Discovery(self::PDP, $this->http, new Psr17Factory()))->metadata();

        self::assertFalse($metadata->offers(Operation::SubjectSearch));
        $this->expectException(UnsupportedOperation::class);
        $metadata->endpoint(Operation::SubjectSearch);
    }

    public function testWithoutMetadataEveryApiIsAtItsDefaultPath(): void
    {
        // §10.1: the default path appended to the decision point's base URL.
        $metadata = Metadata::defaults('https://pdp.example.com/tenant1/');

        self::assertSame(
            'https://pdp.example.com/tenant1/access/v1/evaluation',
            $metadata->endpoint(Operation::Evaluation),
        );
        self::assertSame(
            'https://pdp.example.com/tenant1/access/v1/search/action',
            $metadata->endpoint(Operation::ActionSearch),
        );
        self::assertSame($metadata, $metadata->metadata());
    }
}
