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
 * Where the client learns a decision point's endpoints: `Discovery`, or a `Metadata` given as it is.
 */
interface MetadataProvider
{
    /** @throws Exception\DecisionPointUnavailable when the metadata cannot be had */
    public function metadata(): Metadata;
}
