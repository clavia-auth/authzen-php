<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

/**
 * How far a batch is answered (AuthZEN 1.0 §7.1.2.1).
 */
enum EvaluationsSemantic: string
{
    /** Every question answered, in the order asked: the default. */
    case ExecuteAll = 'execute_all';

    /** Up to and including the first denial (or failure): an `&&`. */
    case DenyOnFirstDeny = 'deny_on_first_deny';

    /** Up to and including the first permit: an `||`. */
    case PermitOnFirstPermit = 'permit_on_first_permit';
}
