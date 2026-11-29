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
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * The answers the middleware gives instead of the handler's: the shapes are the API's to choose, the
 * statuses should stay `403` and `503`. `ProblemResponder` writes RFC 9457 problem documents.
 */
interface Responder
{
    /**
     * The request is not permitted: the decision point denied it (`$decision`), or no question could
     * be asked of it (`$decision` null).
     */
    public function forbidden(ServerRequestInterface $request, ?Decision $decision): ResponseInterface;

    /** No decision could be had. The request must be refused all the same. */
    public function unavailable(ServerRequestInterface $request, AuthZenException $failure): ResponseInterface;
}
