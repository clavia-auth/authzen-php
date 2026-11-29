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
 * How the policy enforcement point proves itself to the decision point (AuthZEN 1.0 §11.2): the value
 * of the `Authorization` header its requests carry.
 *
 * `ClientCredentials` for an OAuth 2.0 access token (Clavia's way), `StaticCredentials` for a key a
 * decision point hands out, `NoCredentials` for one that asks for none.
 */
interface Credentials
{
    /**
     * The `Authorization` header to send, or null to send none.
     *
     * @throws \Clavia\AuthZen\Exception\TokenUnavailable when no token can be obtained
     */
    public function authorization(): ?string;

    /**
     * Forget the credentials the decision point just refused (`401`). True when `authorization()` may
     * now give others, worth one more try; false when it would give the same.
     */
    public function renew(): bool;
}
