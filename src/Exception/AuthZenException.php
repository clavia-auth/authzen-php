<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Exception;

use Throwable;

/**
 * Anything this package throws. Whatever its kind, no decision was made: a policy enforcement point
 * that catches one must refuse what it was asked to allow (AuthZEN 1.0 §5.5, failing closed).
 */
interface AuthZenException extends Throwable
{
}
