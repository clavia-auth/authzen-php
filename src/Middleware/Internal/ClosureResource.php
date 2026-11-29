<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware\Internal;

use Clavia\AuthZen\Middleware\ResourceResolver;
use Clavia\AuthZen\Resource;
use Closure;
use Psr\Http\Message\ServerRequestInterface;

/**
 * A closure given to the middleware as its resource resolver.
 *
 * @internal
 */
final readonly class ClosureResource implements ResourceResolver
{
    /** @param Closure(ServerRequestInterface): Resource $resolve */
    public function __construct(private Closure $resolve)
    {
    }

    #[\Override]
    public function resource(ServerRequestInterface $request): Resource
    {
        return ($this->resolve)($request);
    }
}
