<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Exception;

use LogicException;

/**
 * The decision point does not offer the API asked for: its metadata names no endpoint for it, which
 * AuthZEN 1.0 §9.1.1 says is enough to know it will not answer.
 */
final class UnsupportedOperation extends LogicException implements AuthZenException
{
}
