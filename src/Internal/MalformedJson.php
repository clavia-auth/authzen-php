<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Internal;

use UnexpectedValueException;

/**
 * A document that is not what its specification describes. Never escapes the package: the reader
 * turns it into the failure of whoever sent the document.
 *
 * @internal
 */
final class MalformedJson extends UnexpectedValueException
{
}
