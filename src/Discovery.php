<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

use Clavia\AuthZen\Exception\DecisionPointUnavailable;
use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Internal\Json;
use Clavia\AuthZen\Internal\MalformedJson;
use Clavia\AuthZen\Internal\Transport;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\SimpleCache\CacheInterface;

use function hash;
use function is_string;
use function sprintf;
use function substr;

/**
 * A decision point's metadata, fetched from its well-known URL (AuthZEN 1.0 §9.2) the first time it is
 * needed, never on construction, and kept: in this object, and in the PSR-16 cache when one is given,
 * for an hour by default (§11.9), so that each PHP process does not fetch it again.
 *
 * A document that does not name the decision point it was fetched for is not used (§9.2.3), nor
 * cached. What the cache holds is the document, checked again when it is read back.
 */
final class Discovery implements MetadataProvider
{
    /** PSR-16 promises keys of up to 64 characters: this prefix and 40 digits of a digest. */
    private const string CACHE_PREFIX = 'authzen_metadata_';

    private readonly string $policyDecisionPoint;

    private ?Metadata $metadata = null;

    /**
     * @param string     $policyDecisionPoint the decision point's identifier, `https://management.example.com`
     * @param int<1,max> $ttl                 how long the cache keeps the document, in seconds
     *
     * @throws InvalidValue for an identifier that is not an HTTPS URL without query or fragment
     */
    public function __construct(
        string $policyDecisionPoint,
        private readonly ClientInterface $client,
        private readonly RequestFactoryInterface $requests,
        private readonly ?CacheInterface $cache = null,
        private readonly int $ttl = 3600,
    ) {
        $this->policyDecisionPoint = Metadata::identifier($policyDecisionPoint);
    }

    #[\Override]
    public function metadata(): Metadata
    {
        return $this->metadata ??= $this->cached() ?? $this->fetch();
    }

    private function cached(): ?Metadata
    {
        $document = $this->cache?->get($this->cacheKey());
        if (!is_string($document)) {
            return null;
        }
        try {
            return Metadata::fromDocument(
                Json::decodeObject($document, 'The cached metadata'),
                $this->policyDecisionPoint,
            );
        } catch (MalformedJson) {
            return null;
        }
    }

    /** @throws DecisionPointUnavailable */
    private function fetch(): Metadata
    {
        $url = Metadata::wellKnownUrl($this->policyDecisionPoint);
        try {
            $request = $this->requests->createRequest(RequestMethodInterface::METHOD_GET, $url)
                ->withHeader('Accept', 'application/json');
            $response = $this->client->sendRequest($request);
            if ($response->getStatusCode() !== StatusCodeInterface::STATUS_OK) {
                throw new DecisionPointUnavailable(sprintf(
                    'The decision point\'s metadata at %s answered %d.',
                    $url,
                    $response->getStatusCode(),
                ));
            }
            $body = Transport::body($response);
            $metadata = Metadata::fromDocument(
                Json::decodeObject($body, 'The decision point\'s metadata'),
                $this->policyDecisionPoint,
            );
        } catch (ClientExceptionInterface $e) {
            throw new DecisionPointUnavailable(
                sprintf('The decision point\'s metadata at %s cannot be fetched.', $url),
                0,
                $e,
            );
        } catch (MalformedJson $e) {
            throw new DecisionPointUnavailable($e->getMessage(), 0, $e);
        }
        $this->cache?->set($this->cacheKey(), $body, $this->ttl);

        return $metadata;
    }

    private function cacheKey(): string
    {
        return self::CACHE_PREFIX . substr(hash('sha256', $this->policyDecisionPoint), 0, 40);
    }
}
