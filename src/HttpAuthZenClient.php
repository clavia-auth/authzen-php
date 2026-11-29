<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

use Clavia\AuthZen\Credentials\Credentials;
use Clavia\AuthZen\Credentials\NoCredentials;
use Clavia\AuthZen\Exception\DecisionPointUnavailable;
use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Exception\RequestRejected;
use Clavia\AuthZen\Internal\Json;
use Clavia\AuthZen\Internal\MalformedJson;
use Clavia\AuthZen\Internal\Transport;
use Clavia\AuthZen\Search\ActionSearch;
use Clavia\AuthZen\Search\PageInfo;
use Clavia\AuthZen\Search\ResourceSearch;
use Clavia\AuthZen\Search\SearchResults;
use Clavia\AuthZen\Search\SubjectSearch;
use Fig\Http\Message\StatusCodeInterface;
use JsonException;
use JsonSerializable;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\SimpleCache\CacheInterface;
use stdClass;

use function count;
use function preg_match;
use function sprintf;

/**
 * An AuthZEN 1.0 client over HTTPS (§10.1), on a PSR-18 client, for any decision point.
 *
 * Each request goes to the endpoint the decision point's metadata names, with the `Authorization`
 * header the credentials give. A `401` is answered by renewing the credentials and asking once more.
 *
 * Answers are read strictly, failing closed: only a `200` whose body is the response the specification
 * describes is an answer. A `4xx` is `RequestRejected`; anything else (no connection, a timeout, a
 * `5xx`, a redirect, a body that is not the expected response, a batch answered out of its semantic, a
 * search answering entities of another type, an `X-Request-ID` that is not the one sent) is
 * `DecisionPointUnavailable`. Members the specification does not define are ignored (§10.1.1).
 */
final readonly class HttpAuthZenClient implements AuthZenClient
{
    private Transport $transport;

    public function __construct(
        private MetadataProvider $metadata,
        ClientInterface $client,
        RequestFactoryInterface $requests,
        StreamFactoryInterface $streams,
        private Credentials $credentials = new NoCredentials(),
    ) {
        $this->transport = new Transport($client, $requests, $streams);
    }

    /**
     * A client for the decision point `$policyDecisionPoint`, its endpoints read from its metadata
     * document the first time they are needed (§9.2) and kept in `$cache` for an hour.
     *
     * @throws InvalidValue for an identifier that is not an HTTPS URL without query or fragment
     */
    public static function discover(
        string $policyDecisionPoint,
        ClientInterface $client,
        RequestFactoryInterface&StreamFactoryInterface $factory,
        Credentials $credentials = new NoCredentials(),
        ?CacheInterface $cache = null,
    ): self {
        return new self(
            new Discovery($policyDecisionPoint, $client, $factory, $cache),
            $client,
            $factory,
            $factory,
            $credentials,
        );
    }

    #[\Override]
    public function evaluate(Evaluation $evaluation, ?string $requestId = null): Decision
    {
        $answer = $this->call(Operation::Evaluation, $evaluation, $requestId);

        return $this->read(static fn(): Decision => self::decision($answer, 'The decision'));
    }

    #[\Override]
    public function evaluations(Evaluations $evaluations, ?string $requestId = null): Decisions
    {
        $answer = $this->call(Operation::Evaluations, $evaluations, $requestId);

        return $this->read(static function () use ($answer, $evaluations): Decisions {
            $decisions = [];
            foreach (Json::list($answer, 'evaluations', 'The decisions') as $position => $decision) {
                if (!$decision instanceof stdClass) {
                    throw new MalformedJson(sprintf('Decision %d is not an object.', $position));
                }
                $decisions[] = self::decision($decision, sprintf('Decision %d', $position));
            }
            self::checkSemantic($evaluations, $decisions);

            return Decisions::answering(count($evaluations->evaluations), $decisions);
        });
    }

    #[\Override]
    public function searchSubjects(SubjectSearch $search, ?string $requestId = null): SearchResults
    {
        $answer = $this->call(Operation::SubjectSearch, $search, $requestId);

        return $this->read(static fn(): SearchResults => self::results(
            $answer,
            static function (stdClass $entity, string $what) use ($search): Subject {
                [$type, $id, $properties] = self::entity($entity, $what, $search->subjectType);

                return Subject::of($type, $id, $properties);
            },
        ));
    }

    #[\Override]
    public function searchResources(ResourceSearch $search, ?string $requestId = null): SearchResults
    {
        $answer = $this->call(Operation::ResourceSearch, $search, $requestId);

        return $this->read(static fn(): SearchResults => self::results(
            $answer,
            static function (stdClass $entity, string $what) use ($search): Resource {
                [$type, $id, $properties] = self::entity($entity, $what, $search->resourceType);

                return Resource::of($type, $id, $properties);
            },
        ));
    }

    #[\Override]
    public function searchActions(ActionSearch $search, ?string $requestId = null): SearchResults
    {
        $answer = $this->call(Operation::ActionSearch, $search, $requestId);

        return $this->read(static fn(): SearchResults => self::results(
            $answer,
            static function (stdClass $entity, string $what): Action {
                $properties = Json::optionalObject($entity, 'properties', $what);

                return Action::named(
                    Json::string($entity, 'name', $what),
                    $properties === null ? [] : Json::toArray($properties),
                );
            },
        ));
    }

    /**
     * Send the request, renewing the credentials once on a `401`, and give the answer's body.
     *
     * @throws DecisionPointUnavailable
     * @throws RequestRejected
     * @throws \Clavia\AuthZen\Exception\UnsupportedOperation
     */
    private function call(Operation $operation, JsonSerializable $request, ?string $requestId): stdClass
    {
        $endpoint = $this->metadata->metadata()->endpoint($operation);
        try {
            $body = Json::encode($request);
        } catch (JsonException $e) {
            throw new InvalidValue('The request cannot be written as JSON: ' . $e->getMessage(), 0, $e);
        }
        $headers = [];
        if ($requestId !== null) {
            if (preg_match('/^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/D', $requestId) !== 1) {
                throw new InvalidValue('A request identifier must be visible ASCII.');
            }
            $headers['X-Request-ID'] = $requestId;
        }

        $response = $this->send($endpoint, $body, $headers);
        if ($response->getStatusCode() === StatusCodeInterface::STATUS_UNAUTHORIZED && $this->credentials->renew()) {
            $response = $this->send($endpoint, $body, $headers);
        }

        $status = $response->getStatusCode();
        try {
            $content = Transport::body($response);
        } catch (MalformedJson $e) {
            throw new DecisionPointUnavailable(sprintf('%s: %s', $endpoint, $e->getMessage()), 0, $e);
        }
        if (
            $status >= StatusCodeInterface::STATUS_BAD_REQUEST
            && $status < StatusCodeInterface::STATUS_INTERNAL_SERVER_ERROR
        ) {
            throw RequestRejected::withStatus($status, $endpoint, $content);
        }
        if ($status !== StatusCodeInterface::STATUS_OK) {
            throw new DecisionPointUnavailable(sprintf('The decision point answered %s with %d.', $endpoint, $status));
        }
        if ($requestId !== null && $response->hasHeader('X-Request-ID')) {
            if ($response->getHeaderLine('X-Request-ID') !== $requestId) {
                throw new DecisionPointUnavailable(sprintf(
                    'The decision point answered %s for another request than the one sent (X-Request-ID).',
                    $endpoint,
                ));
            }
        }

        try {
            return Json::decodeObject($content, sprintf('The answer of %s', $endpoint));
        } catch (MalformedJson $e) {
            throw new DecisionPointUnavailable($e->getMessage(), 0, $e);
        }
    }

    /**
     * @param array<string, string> $headers
     *
     * @throws DecisionPointUnavailable
     */
    private function send(string $endpoint, string $body, array $headers): ResponseInterface
    {
        $authorization = $this->credentials->authorization();
        if ($authorization !== null) {
            $headers['Authorization'] = $authorization;
        }
        try {
            return $this->transport->postJson($endpoint, $body, $headers);
        } catch (ClientExceptionInterface $e) {
            throw new DecisionPointUnavailable(
                sprintf('The decision point at %s cannot be reached.', $endpoint),
                0,
                $e,
            );
        }
    }

    /**
     * Read an answer, a malformed one being the decision point's failure.
     *
     * @template T
     *
     * @param callable(): T $reader
     *
     * @return T
     *
     * @throws DecisionPointUnavailable
     */
    private function read(callable $reader): mixed
    {
        try {
            return $reader();
        } catch (MalformedJson | InvalidValue $e) {
            throw new DecisionPointUnavailable('The decision point\'s answer is malformed: ' . $e->getMessage(), 0, $e);
        }
    }

    /** @throws MalformedJson */
    private static function decision(stdClass $answer, string $what): Decision
    {
        $context = Json::optionalObject($answer, 'context', $what);
        $context = $context === null ? [] : Json::toArray($context);

        return Json::bool($answer, 'decision', $what) ? Decision::permit($context) : Decision::deny($context);
    }

    /**
     * A batch answered as its semantic allows (§7.1.2.1): every question; or, for a short-circuiting
     * semantic, the questions up to and including the first that stops it, every one before it being
     * one that does not. A decision point answering every question of a short-circuiting batch is
     * taken at its word: each answer is still the answer to its question.
     *
     * @param list<Decision> $decisions
     *
     * @throws MalformedJson
     */
    private static function checkSemantic(Evaluations $evaluations, array $decisions): void
    {
        $asked = count($evaluations->evaluations);
        $answered = count($decisions);
        if ($answered === $asked) {
            return;
        }
        if ($answered === 0 || $answered > $asked || $evaluations->semantic === EvaluationsSemantic::ExecuteAll) {
            throw new MalformedJson(sprintf('%d decisions answer %d questions.', $answered, $asked));
        }
        $stopsOn = $evaluations->semantic === EvaluationsSemantic::PermitOnFirstPermit;
        foreach ($decisions as $position => $decision) {
            if (($decision->decision === $stopsOn) !== ($position === $answered - 1)) {
                throw new MalformedJson(sprintf(
                    'The batch did not stop where %s stops it.',
                    $evaluations->semantic->value,
                ));
            }
        }
    }

    /**
     * @template T of Subject|Resource|Action
     *
     * @param callable(stdClass, string): T $entity
     *
     * @return SearchResults<T>
     *
     * @throws MalformedJson
     * @throws InvalidValue
     */
    private static function results(stdClass $answer, callable $entity): SearchResults
    {
        $what = 'The search results';
        $results = [];
        foreach (Json::list($answer, 'results', $what) as $position => $result) {
            if (!$result instanceof stdClass) {
                throw new MalformedJson(sprintf('Result %d is not an object.', $position));
            }
            $results[] = $entity($result, sprintf('Result %d', $position));
        }
        $page = Json::optionalObject($answer, 'page', $what);
        if ($page !== null) {
            $properties = Json::optionalObject($page, 'properties', 'The page');
            $page = PageInfo::of(
                Json::string($page, 'next_token', 'The page'),
                Json::optionalCount($page, 'count', 'The page'),
                Json::optionalCount($page, 'total', 'The page'),
                $properties === null ? [] : Json::toArray($properties),
            );
        }
        $context = Json::optionalObject($answer, 'context', $what);

        return SearchResults::of($results, $page, $context === null ? [] : Json::toArray($context));
    }

    /**
     * A subject or a resource found by a search, which must be of the type searched for (§8.3).
     *
     * @return array{string, string, array<string, mixed>}
     *
     * @throws MalformedJson
     */
    private static function entity(stdClass $entity, string $what, string $type): array
    {
        if (Json::string($entity, 'type', $what) !== $type) {
            throw new MalformedJson(sprintf('%s is not of the type searched for.', $what));
        }
        $properties = Json::optionalObject($entity, 'properties', $what);

        return [$type, Json::string($entity, 'id', $what), $properties === null ? [] : Json::toArray($properties)];
    }
}
