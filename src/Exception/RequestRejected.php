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

use function sprintf;
use function substr;

/**
 * The decision point refused the request itself (AuthZEN 1.0 §10.1.2): `400` for a question it cannot
 * ask, `401` for credentials it does not accept (after one renewal), `403` for a caller it does not
 * serve, or another `4xx`. This is a fault of the policy enforcement point's configuration, not a
 * denial: asking the same question again will not help.
 *
 * The message names the endpoint and the status only. The decision point's own words are kept apart
 * (`detail()`), for a log, so that they are never echoed to whoever made the protected request.
 */
final class RequestRejected extends RuntimeException implements AuthZenException
{
    /** The most of the response body `detail()` keeps. */
    private const int DETAIL_LENGTH = 1000;

    private function __construct(string $message, private readonly int $status, private readonly string $detail)
    {
        parent::__construct($message, $status);
    }

    public static function withStatus(int $status, string $endpoint, string $body = ''): self
    {
        return new self(
            sprintf('The decision point refused the request to %s with %d.', $endpoint, $status),
            $status,
            substr($body, 0, self::DETAIL_LENGTH),
        );
    }

    /** The HTTP status the decision point answered with. */
    public function status(): int
    {
        return $this->status;
    }

    /** The start of the decision point's response body, at most 1,000 bytes. */
    public function detail(): string
    {
        return $this->detail;
    }
}
