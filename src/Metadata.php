<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Exception\UnsupportedOperation;
use Clavia\AuthZen\Internal\Json;
use Clavia\AuthZen\Internal\MalformedJson;
use stdClass;

use function is_string;
use function parse_url;
use function preg_match;
use function property_exists;
use function rtrim;
use function sprintf;
use function strlen;
use function strpbrk;
use function strpos;
use function strtolower;
use function substr;

/**
 * What a decision point says of itself (AuthZEN 1.0 §9.1): its identifier, the endpoints of the APIs
 * it offers, and its capabilities.
 *
 * Built by `Discovery` from the metadata document, or by `defaults()` for a decision point that
 * publishes none, with every endpoint at its default path (§10.1). A decision point's metadata is its
 * own provider, so it can be handed to the client as it is.
 *
 * `signed_metadata` (§9.1.3) is not read, which the specification allows: the document is trusted as
 * far as the HTTPS connection it came over, and its identifier is checked (§9.2.3).
 */
final readonly class Metadata implements MetadataProvider
{
    /**
     * @param array<string, string> $endpoints   by metadata parameter, only those the decision point offers
     * @param list<string>          $capabilities
     * @param array<string, mixed>  $document    every member of the document, those not understood included
     */
    private function __construct(
        public string $policyDecisionPoint,
        private array $endpoints,
        public array $capabilities,
        public array $document,
    ) {
    }

    /**
     * A decision point that publishes no metadata, every API at its default path under the identifier.
     *
     * @throws InvalidValue for an identifier that is not an HTTPS URL without query or fragment
     */
    public static function defaults(string $policyDecisionPoint): self
    {
        $identifier = self::identifier($policyDecisionPoint);
        $base = rtrim($identifier, '/');
        $endpoints = [];
        foreach (Operation::cases() as $operation) {
            $endpoints[$operation->metadataParameter()] = $base . $operation->defaultPath();
        }

        return new self($identifier, $endpoints, [], ['policy_decision_point' => $identifier] + $endpoints);
    }

    /**
     * The metadata document fetched for `$policyDecisionPoint`, which it must name exactly (§9.2.3).
     *
     * @throws MalformedJson for a document that is not metadata, or that names another decision point
     *
     * @internal read by `Discovery`
     */
    public static function fromDocument(stdClass $document, string $policyDecisionPoint): self
    {
        $what = 'The decision point\'s metadata';
        $identifier = Json::string($document, 'policy_decision_point', $what);
        if ($identifier !== $policyDecisionPoint) {
            throw new MalformedJson(sprintf('%s names another decision point than the one it was fetched for.', $what));
        }
        $endpoints = [];
        foreach (Operation::cases() as $operation) {
            $parameter = $operation->metadataParameter();
            $endpoint = Json::optionalString($document, $parameter, $what);
            if ($endpoint === null) {
                continue;
            }
            if (!self::isHttpsUrl($endpoint)) {
                throw new MalformedJson(sprintf('%s gives a "%s" that is not an HTTPS URL.', $what, $parameter));
            }
            $endpoints[$parameter] = $endpoint;
        }
        if (!isset($endpoints[Operation::Evaluation->metadataParameter()])) {
            throw new MalformedJson(sprintf('%s has no "access_evaluation_endpoint".', $what));
        }
        $capabilities = [];
        if (property_exists($document, 'capabilities')) {
            foreach (Json::list($document, 'capabilities', $what) as $capability) {
                if (!is_string($capability)) {
                    throw new MalformedJson(sprintf('%s has a capability that is not a string.', $what));
                }
                $capabilities[] = $capability;
            }
        }

        return new self($identifier, $endpoints, $capabilities, Json::toArray($document));
    }

    /**
     * A decision point identifier (§9.1.1): an HTTPS URL without query or fragment.
     *
     * @throws InvalidValue
     *
     * @internal
     */
    public static function identifier(string $policyDecisionPoint): string
    {
        if (!self::isHttpsUrl($policyDecisionPoint) || strpbrk($policyDecisionPoint, '?#') !== false) {
            throw new InvalidValue('A decision point identifier must be an HTTPS URL without query or fragment.');
        }

        return $policyDecisionPoint;
    }

    /**
     * Where the metadata of a decision point is published (§9.2): the well-known path inserted between
     * the host and the path, a path's terminating slash removed as RFC 8414 §3.1 does.
     *
     * @throws InvalidValue
     */
    public static function wellKnownUrl(string $policyDecisionPoint): string
    {
        $identifier = self::identifier($policyDecisionPoint);
        $authorityEnd = strpos($identifier, '/', strlen('https://'));
        $origin = $authorityEnd === false ? $identifier : substr($identifier, 0, $authorityEnd);
        $path = $authorityEnd === false ? '' : rtrim(substr($identifier, $authorityEnd), '/');

        return $origin . '/.well-known/authzen-configuration' . $path;
    }

    /** Whether the decision point offers this API. */
    public function offers(Operation $operation): bool
    {
        return isset($this->endpoints[$operation->metadataParameter()]);
    }

    /**
     * The URL to send the API's requests to.
     *
     * @throws UnsupportedOperation when the metadata names no endpoint for it (§9.1.1)
     */
    public function endpoint(Operation $operation): string
    {
        return $this->endpoints[$operation->metadataParameter()] ?? throw new UnsupportedOperation(sprintf(
            'The decision point %s offers no %s.',
            $this->policyDecisionPoint,
            $operation->metadataParameter(),
        ));
    }

    #[\Override]
    public function metadata(): self
    {
        return $this;
    }

    private static function isHttpsUrl(string $url): bool
    {
        $parts = parse_url($url);

        return $parts !== false
            && strtolower($parts['scheme'] ?? '') === 'https'
            && ($parts['host'] ?? '') !== ''
            && !isset($parts['user'])
            && !isset($parts['pass'])
            && preg_match('/^[^\s\x00-\x1f\x7f]+$/D', $url) === 1;
    }
}
