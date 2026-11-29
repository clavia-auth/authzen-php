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
 * A decision point's answer to one question (AuthZEN 1.0 §5.5): permitted or not, and an optional
 * context (reasons, obligations, hints) whose meaning is the decision point's.
 *
 * Only `true` lets the request go forward: `false` "MUST NOT be permitted to go forward", and so must
 * anything that is not a decision, which this package never turns into one.
 */
final readonly class Decision
{
    /** @param array<string, mixed> $context */
    private function __construct(public bool $decision, public array $context)
    {
    }

    /** @param array<string, mixed> $context */
    public static function permit(array $context = []): self
    {
        return new self(true, $context);
    }

    /** @param array<string, mixed> $context */
    public static function deny(array $context = []): self
    {
        return new self(false, $context);
    }

    public function isPermitted(): bool
    {
        return $this->decision;
    }
}
