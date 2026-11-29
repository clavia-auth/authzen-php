<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Exception;

use InvalidArgumentException;

/**
 * A value the information model cannot hold (AuthZEN 1.0 §5): an empty type or identifier, a batch
 * whose evaluation lacks a subject, an action or a resource, an identifier that is not an HTTPS URL.
 */
final class InvalidValue extends InvalidArgumentException implements AuthZenException
{
}
