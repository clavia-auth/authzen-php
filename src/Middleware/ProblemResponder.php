<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use Clavia\AuthZen\Decision;
use Clavia\AuthZen\Exception\AuthZenException;
use Fig\Http\Message\StatusCodeInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

use function json_encode;

/**
 * Refusals as RFC 9457 problem documents, never cached (`Cache-Control: no-store`).
 *
 * They say what happened and nothing more: not the decision's context, which is for the API, nor the
 * failure, which is for its logs; no value of the request is repeated.
 */
final readonly class ProblemResponder implements Responder
{
    public function __construct(
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
    ) {
    }

    #[\Override]
    public function forbidden(ServerRequestInterface $request, ?Decision $decision): ResponseInterface
    {
        return $this->problem(StatusCodeInterface::STATUS_FORBIDDEN, 'Forbidden', 'This request is not permitted.');
    }

    #[\Override]
    public function unavailable(ServerRequestInterface $request, AuthZenException $failure): ResponseInterface
    {
        return $this->problem(
            StatusCodeInterface::STATUS_SERVICE_UNAVAILABLE,
            'Service Unavailable',
            'Whether this request is permitted cannot be decided now.',
        );
    }

    private function problem(int $status, string $title, string $detail): ResponseInterface
    {
        $body = json_encode(
            ['type' => 'about:blank', 'title' => $title, 'status' => $status, 'detail' => $detail],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );

        return $this->responses->createResponse($status)
            ->withHeader('Content-Type', 'application/problem+json')
            ->withHeader('Cache-Control', 'no-store')
            ->withBody($this->streams->createStream($body));
    }
}
