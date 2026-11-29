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
use Clavia\AuthZen\Internal\Values;
use Clavia\AuthZen\Resource;
use JsonSerializable;

/**
 * Who may take the action on the resource (AuthZEN 1.0 §8.4): the subjects of one type, found directly
 * or through other relations. The subject is named by its type alone.
 */
final readonly class SubjectSearch implements JsonSerializable
{
    /** @param array<string, mixed> $context */
    private function __construct(
        public string $subjectType,
        public Action $action,
        public Resource $resource,
        public array $context,
        public ?Page $page,
    ) {
    }

    /**
     * @param array<string, mixed> $context
     *
     * @throws \Clavia\AuthZen\Exception\InvalidValue for an empty type, or a context that is not an object
     */
    public static function of(
        string $subjectType,
        Action $action,
        Resource $resource,
        array $context = [],
        ?Page $page = null,
    ): self {
        return new self(
            Values::nonEmpty($subjectType, 'A subject\'s type'),
            $action,
            $resource,
            Values::object($context, 'A context'),
            $page,
        );
    }

    /** The same search, for the page after `$previous`; null when `$previous` was the last. */
    public function after(SearchResults $previous): ?self
    {
        $token = $previous->nextToken();

        return $token === null ? null : new self(
            $this->subjectType,
            $this->action,
            $this->resource,
            $this->context,
            ($this->page ?? Page::of())->after($token),
        );
    }

    /**
     * @return array{subject: array{type: string}, action: Action, resource: Resource, context?: object, page?: Page}
     */
    #[\Override]
    public function jsonSerialize(): array
    {
        $search = [
            'subject' => ['type' => $this->subjectType],
            'action' => $this->action,
            'resource' => $this->resource,
        ];
        if ($this->context !== []) {
            $search['context'] = (object) $this->context;
        }
        if ($this->page !== null) {
            $search['page'] = $this->page;
        }

        return $search;
    }
}
