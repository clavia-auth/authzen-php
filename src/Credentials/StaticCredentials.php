<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Credentials;

use Clavia\AuthZen\Exception\InvalidValue;

use function preg_match;

/**
 * Credentials that do not change: a bearer token or an API key obtained elsewhere, as the AuthZEN
 * interoperability decision points take.
 */
final readonly class StaticCredentials implements Credentials
{
    private function __construct(private string $authorization)
    {
    }

    /**
     * `Authorization: Bearer <token>` (RFC 6750 §2.1).
     *
     * @throws InvalidValue for a value that is not a `b64token`
     */
    public static function bearer(#[\SensitiveParameter] string $token): self
    {
        if (preg_match('/^[A-Za-z0-9\-._~+\/]+=*$/D', $token) !== 1) {
            throw new InvalidValue('A bearer token must be a b64token (RFC 6750 §2.1).');
        }

        return new self('Bearer ' . $token);
    }

    /**
     * The `Authorization` header exactly as given, for a decision point with a scheme of its own.
     *
     * @throws InvalidValue for a value a header cannot carry
     */
    public static function header(#[\SensitiveParameter] string $authorization): self
    {
        if (preg_match('/^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/D', $authorization) !== 1) {
            throw new InvalidValue('An Authorization header must be visible ASCII.');
        }

        return new self($authorization);
    }

    #[\Override]
    public function authorization(): string
    {
        return $this->authorization;
    }

    #[\Override]
    public function renew(): bool
    {
        return false;
    }
}
