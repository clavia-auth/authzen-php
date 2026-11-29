<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Exception;

use RuntimeException;

/**
 * The decision point gave no usable answer: it could not be reached or timed out, it failed (`5xx`),
 * it answered something that is not the response its specification describes, or its metadata did not
 * name the identifier it was fetched for (AuthZEN 1.0 §9.2.3). Asking again later may succeed.
 */
class DecisionPointUnavailable extends RuntimeException implements AuthZenException
{
}
