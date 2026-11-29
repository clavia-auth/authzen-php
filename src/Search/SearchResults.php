<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Search;

use Clavia\AuthZen\Action;
use Clavia\AuthZen\Resource;
use Clavia\AuthZen\Subject;
use Countable;

use function count;

/**
 * One page of a search's answer (AuthZEN 1.0 §8.3): the entities found, where the page stands, and the
 * decision point's context, if any.
 *
 * A search answers what would be permitted; it is not a decision. An entity found here, evaluated
 * later, should be permitted, but nothing guarantees it (§8): enforce with an evaluation.
 *
 * @template-covariant T of Subject|Resource|Action
 */
final readonly class SearchResults implements Countable
{
    /**
     * @param list<T>              $results
     * @param array<string, mixed> $context
     */
    private function __construct(public array $results, public ?PageInfo $page, public array $context)
    {
    }

    /**
     * @template E of Subject|Resource|Action
     *
     * @param list<E>              $results
     * @param array<string, mixed> $context
     *
     * @return self<E>
     *
     * @internal read from a decision point's answer by the client
     */
    public static function of(array $results, ?PageInfo $page = null, array $context = []): self
    {
        return new self($results, $page, $context);
    }

    /** The next page's token, or null when this page is the last (or the only one). */
    public function nextToken(): ?string
    {
        return $this->page === null || $this->page->isLast() ? null : $this->page->nextToken;
    }

    #[\Override]
    public function count(): int
    {
        return count($this->results);
    }
}
