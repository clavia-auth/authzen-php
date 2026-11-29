<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Exception;

/**
 * No access token could be obtained to call the decision point: the authorization server could not be
 * reached, refused the client (RFC 6749 §5.2), or answered something that is not a token response. As
 * for the decision point itself, nothing was decided.
 */
final class TokenUnavailable extends DecisionPointUnavailable
{
}
