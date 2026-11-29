<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Integration;

use Clavia\AuthZen\Credentials\Credentials;
use Clavia\AuthZen\Credentials\NoCredentials;
use Clavia\AuthZen\Credentials\StaticCredentials;
use Clavia\AuthZen\Decision;
use Clavia\AuthZen\HttpAuthZenClient;
use Clavia\AuthZen\Metadata;
use Clavia\AuthZen\Test\Support\Recording;
use GuzzleHttp\Client;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\TestCase;

use function array_map;
use function getenv;
use function is_string;
use function sprintf;

/**
 * The recorded Todo scenario (`test/Interop/fixtures`) against a live AuthZEN decision point of the
 * working group's interoperability events, as their own harness plays it: every endpoint at its
 * default path (§10.1), the key, if any, sent as the `Authorization` header.
 *
 * Skipped unless `AUTHZEN_INTEROP_PDP` names one (`https://topaz-todo-proxy.authzen-interop.net`);
 * `AUTHZEN_INTEROP_AUTHORIZATION` is the header, when it asks for one.
 */
final class InteropDecisionPointTest extends TestCase
{
    private HttpAuthZenClient $client;

    #[\Override]
    protected function setUp(): void
    {
        $pdp = getenv('AUTHZEN_INTEROP_PDP');
        if (!is_string($pdp) || $pdp === '') {
            self::markTestSkipped('AUTHZEN_INTEROP_PDP names no interoperability decision point.');
        }
        $authorization = getenv('AUTHZEN_INTEROP_AUTHORIZATION');
        $factory = new HttpFactory();
        $this->client = new HttpAuthZenClient(
            Metadata::defaults($pdp),
            new Client([
                RequestOptions::TIMEOUT => 10,
                RequestOptions::ALLOW_REDIRECTS => false,
                RequestOptions::HTTP_ERRORS => false,
            ]),
            $factory,
            $factory,
            is_string($authorization) && $authorization !== ''
                ? StaticCredentials::header($authorization)
                : new NoCredentials(),
        );
    }

    public function testEveryRecordedEvaluationIsDecidedAsRecorded(): void
    {
        $recording = Recording::todo();
        $wrong = [];
        foreach ($recording->evaluationEntries() as $position => $entry) {
            $decision = $this->client->evaluate(Recording::evaluation($entry['request']));
            if ($decision->decision !== $entry['expected']) {
                $wrong[] = $position;
            }
        }

        self::assertSame([], $wrong, 'These recorded evaluations were decided otherwise.');
    }

    public function testEveryRecordedBatchIsDecidedAsRecorded(): void
    {
        foreach (Recording::todo()->evaluationsEntries() as $position => $entry) {
            $decisions = $this->client->evaluations(Recording::evaluations($entry['request']));

            self::assertEquals(
                $entry['expected'],
                array_map(static fn(Decision $d): array => ['decision' => $d->decision], $decisions->decisions),
                sprintf('Batch %d', $position),
            );
        }
    }
}
