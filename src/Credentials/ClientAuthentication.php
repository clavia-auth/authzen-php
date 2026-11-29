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
 * How the client authenticates at the token endpoint (RFC 6749 §2.3.1), named as RFC 7591 §2 names
 * `token_endpoint_auth_method`. It must be the one the client is registered with: Clavia refuses a
 * secret sent through the other door.
 */
enum ClientAuthentication: string
{
    /** HTTP Basic, the identifier and the secret each form-encoded first: what servers must support. */
    case SecretBasic = 'client_secret_basic';

    /** `client_id` and `client_secret` in the request body. */
    case SecretPost = 'client_secret_post';
}
