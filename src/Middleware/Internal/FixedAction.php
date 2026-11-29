<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware\Internal;

use Clavia\AuthZen\Action;
use Clavia\AuthZen\Middleware\ActionResolver;
use Psr\Http\Message\ServerRequestInterface;

/**
 * The one action a route stands for, given to the middleware as it is.
 *
 * @internal
 */
final readonly class FixedAction implements ActionResolver
{
    public function __construct(private Action $action)
    {
    }

    #[\Override]
    public function action(ServerRequestInterface $request): Action
    {
        return $this->action;
    }
}
