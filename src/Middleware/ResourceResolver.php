<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use Clavia\AuthZen\Resource;
use Psr\Http\Message\ServerRequestInterface;

/**
 * What the request acts on, usually from the route's parameters.
 */
interface ResourceResolver
{
    /** @throws Unresolvable */
    public function resource(ServerRequestInterface $request): Resource;
}
