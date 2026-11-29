<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Support;

use Fig\Http\Message\StatusCodeInterface;
use Nyholm\Psr7\Response;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** The protected route: answers `200` and keeps the requests that reached it. */
final class RecordingHandler implements RequestHandlerInterface
{
    /** @var list<ServerRequestInterface> */
    public array $handled = [];

    #[\Override]
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $this->handled[] = $request;

        return new Response(StatusCodeInterface::STATUS_OK, [], 'the protected resource');
    }
}
