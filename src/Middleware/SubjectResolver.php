<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use Clavia\AuthZen\Subject;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Who the request acts for. Read it from what the API's authentication established (a validated
 * token's claims), never from what the request merely says.
 */
interface SubjectResolver
{
    /** @throws Unresolvable */
    public function subject(ServerRequestInterface $request): Subject;
}
