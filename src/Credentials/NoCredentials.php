<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Credentials;

/**
 * No `Authorization` header, for a decision point that asks for none (one on a private network, or
 * behind a gateway that authenticates for it).
 */
final readonly class NoCredentials implements Credentials
{
    #[\Override]
    public function authorization(): ?string
    {
        return null;
    }

    #[\Override]
    public function renew(): bool
    {
        return false;
    }
}
