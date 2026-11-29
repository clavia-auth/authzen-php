<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Support;

use Closure;
use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Response;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

use function array_key_last;
use function array_shift;
use function json_decode;
use function json_encode;
use function sprintf;

/**
 * A PSR-18 client that answers from a script and records what it was sent, so that no test reaches
 * the network.
 */
final class FakeHttpClient implements ClientInterface
{
    /** @var list<RequestInterface> */
    public array $requests = [];

    /** @var list<ResponseInterface|Closure(RequestInterface): ResponseInterface|\Throwable> */
    private array $script = [];

    /** @param ResponseInterface|Closure(RequestInterface): ResponseInterface|\Throwable ...$answers */
    public function willAnswer(ResponseInterface|Closure|\Throwable ...$answers): self
    {
        foreach ($answers as $answer) {
            $this->script[] = $answer;
        }

        return $this;
    }

    /**
     * @param array<array-key, mixed>|object $body
     * @param array<string, string>          $headers
     */
    public static function json(
        array|object $body,
        int $status = StatusCodeInterface::STATUS_OK,
        array $headers = [],
    ): ResponseInterface {
        return new Response(
            $status,
            ['Content-Type' => 'application/json'] + $headers,
            json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
        );
    }

    #[\Override]
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;
        $answer = array_shift($this->script) ?? throw new RuntimeException(sprintf(
            'No answer scripted for %s %s.',
            $request->getMethod(),
            (string) $request->getUri(),
        ));
        if ($answer instanceof \Throwable) {
            throw $answer;
        }

        if ($answer instanceof ResponseInterface) {
            return $answer;
        }

        return $answer($request);
    }

    public function last(): RequestInterface
    {
        return $this->requests[array_key_last($this->requests) ?? throw new RuntimeException('Nothing was sent.')];
    }

    /** The JSON body of the last request, an object, decoded with objects kept objects. */
    public function lastJson(): \stdClass
    {
        return self::decode((string) $this->last()->getBody());
    }

    public static function decode(string $json): \stdClass
    {
        $decoded = json_decode($json, false, 512, JSON_THROW_ON_ERROR);
        if (!$decoded instanceof \stdClass) {
            throw new RuntimeException('Not a JSON object.');
        }

        return $decoded;
    }
}
