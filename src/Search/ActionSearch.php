<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Search;

use Clavia\AuthZen\Internal\Values;
use Clavia\AuthZen\Resource;
use Clavia\AuthZen\Subject;
use JsonSerializable;

/**
 * What the subject may do to the resource (AuthZEN 1.0 §8.6). There is no action in the request.
 */
final readonly class ActionSearch implements JsonSerializable
{
    /** @param array<string, mixed> $context */
    private function __construct(
        public Subject $subject,
        public Resource $resource,
        public array $context,
        public ?Page $page,
    ) {
    }

    /**
     * @param array<string, mixed> $context
     *
     * @throws \Clavia\AuthZen\Exception\InvalidValue for a context that is not an object
     */
    public static function of(Subject $subject, Resource $resource, array $context = [], ?Page $page = null): self
    {
        return new self($subject, $resource, Values::object($context, 'A context'), $page);
    }

    /** The same search, for the page after `$previous`; null when `$previous` was the last. */
    public function after(SearchResults $previous): ?self
    {
        $token = $previous->nextToken();

        return $token === null ? null : new self(
            $this->subject,
            $this->resource,
            $this->context,
            ($this->page ?? Page::of())->after($token),
        );
    }

    /** @return array{subject: Subject, resource: Resource, context?: object, page?: Page} */
    #[\Override]
    public function jsonSerialize(): array
    {
        $search = ['subject' => $this->subject, 'resource' => $this->resource];
        if ($this->context !== []) {
            $search['context'] = (object) $this->context;
        }
        if ($this->page !== null) {
            $search['page'] = $this->page;
        }

        return $search;
    }
}
