<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

use Countable;

use function count;

/**
 * A decision point's answers to a batch (AuthZEN 1.0 §7.2), in the order asked.
 *
 * A short-circuiting semantic answers up to and including the question that stopped it, so there may
 * be fewer answers than questions; a question left unanswered is never permitted (`at()` gives null,
 * `allPermitted()` is false).
 */
final readonly class Decisions implements Countable
{
    /** @param list<Decision> $decisions */
    private function __construct(public array $decisions, public int $asked)
    {
    }

    /**
     * @param list<Decision> $decisions
     *
     * @internal answers are checked against what was asked by the client that read them
     */
    public static function answering(int $asked, array $decisions): self
    {
        return new self($decisions, $asked);
    }

    /** The answer to the question at this position (from 0), or null when it was not answered. */
    public function at(int $position): ?Decision
    {
        return $this->decisions[$position] ?? null;
    }

    /** Whether every question asked was answered, and permitted. */
    public function allPermitted(): bool
    {
        if (count($this->decisions) !== $this->asked) {
            return false;
        }
        foreach ($this->decisions as $decision) {
            if (!$decision->decision) {
                return false;
            }
        }

        return true;
    }

    /** Whether at least one question was permitted. */
    public function anyPermitted(): bool
    {
        foreach ($this->decisions as $decision) {
            if ($decision->decision) {
                return true;
            }
        }

        return false;
    }

    /** The number of answers, which a short-circuiting semantic may make fewer than the questions. */
    #[\Override]
    public function count(): int
    {
        return count($this->decisions);
    }
}
