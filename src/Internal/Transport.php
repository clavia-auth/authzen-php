<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Internal;

use Fig\Http\Message\RequestMethodInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;
use RuntimeException;

use function http_build_query;
use function strlen;

/**
 * The requests this package sends, over the PSR-18 client it is given, and the bodies it reads back,
 * bounded.
 *
 * Timeouts and redirects are the PSR-18 client's: give it a short timeout (the README's "Fail closed")
 * and no redirects followed.
 *
 * @internal
 */
final readonly class Transport
{
    /** The most of a response body read: far more than any answer of these APIs needs. */
    private const int MAX_BODY = 4 * 1024 * 1024;

    public function __construct(
        private ClientInterface $client,
        private RequestFactoryInterface $requests,
        private StreamFactoryInterface $streams,
    ) {
    }

    /**
     * @param array<string, string> $headers
     *
     * @throws ClientExceptionInterface
     */
    public function get(string $url, array $headers = []): ResponseInterface
    {
        $request = $this->requests->createRequest(RequestMethodInterface::METHOD_GET, $url)
            ->withHeader('Accept', 'application/json');
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return $this->client->sendRequest($request);
    }

    /**
     * @param array<string, string> $headers
     *
     * @throws ClientExceptionInterface
     */
    public function postJson(string $url, string $json, array $headers = []): ResponseInterface
    {
        return $this->post($url, 'application/json', $json, $headers);
    }

    /**
     * An `application/x-www-form-urlencoded` body (RFC 6749 Appendix B).
     *
     * @param array<string, string> $parameters
     * @param array<string, string> $headers
     *
     * @throws ClientExceptionInterface
     */
    public function postForm(string $url, array $parameters, array $headers = []): ResponseInterface
    {
        return $this->post(
            $url,
            'application/x-www-form-urlencoded',
            http_build_query($parameters, '', '&', PHP_QUERY_RFC1738),
            $headers,
        );
    }

    /**
     * The response body, refused past 4 MiB.
     *
     * @throws MalformedJson when the body is too large or cannot be read
     */
    public static function body(ResponseInterface $response): string
    {
        $stream = $response->getBody();
        try {
            $body = '';
            while (!$stream->eof()) {
                $body .= $stream->read(65536);
                if (strlen($body) > self::MAX_BODY) {
                    throw new MalformedJson('The response is larger than any answer of these APIs.');
                }
            }
        } catch (RuntimeException $e) {
            throw $e instanceof MalformedJson ? $e : new MalformedJson('The response cannot be read.', 0, $e);
        }

        return $body;
    }

    /**
     * @param array<string, string> $headers
     *
     * @throws ClientExceptionInterface
     */
    private function post(string $url, string $contentType, string $body, array $headers): ResponseInterface
    {
        $request = $this->requests->createRequest(RequestMethodInterface::METHOD_POST, $url)
            ->withHeader('Accept', 'application/json')
            ->withHeader('Content-Type', $contentType)
            ->withBody($this->streams->createStream($body));
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return $this->client->sendRequest($request);
    }
}
