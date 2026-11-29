<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use Psr\Http\Message\ServerRequestInterface;

/**
 * What the decision point should know of the request beyond its subject, action and resource (AuthZEN
 * 1.0 §5.4): the time, the network, a risk score, for its policies or conditions to read.
 */
interface ContextResolver
{
    /**
     * @return array<string, mixed>
     *
     * @throws Unresolvable
     */
    public function context(ServerRequestInterface $request): array;
}
