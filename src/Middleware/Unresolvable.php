<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use RuntimeException;

/**
 * A resolver cannot map the request to what a question needs: no authenticated subject, an HTTP method
 * no action stands for, no resource identifier in the route. Nothing can be asked, so nothing is
 * permitted: the middleware refuses (`403`) without calling the decision point.
 */
final class Unresolvable extends RuntimeException
{
}
