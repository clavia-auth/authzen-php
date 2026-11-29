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
use Clavia\AuthZen\Subject;
use JsonSerializable;

/**
 * What the subject may take the action on (AuthZEN 1.0 §8.5): the resources of one type, found
 * directly or through other relations. The resource is named by its type alone.
 */
final readonly class ResourceSearch implements JsonSerializable
{
    /** @param array<string, mixed> $context */
    private function __construct(
        public Subject $subject,
        public Action $action,
        public string $resourceType,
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
        Subject $subject,
        Action $action,
        string $resourceType,
        array $context = [],
        ?Page $page = null,
    ): self {
        return new self(
            $subject,
            $action,
            Values::nonEmpty($resourceType, 'A resource\'s type'),
            Values::object($context, 'A context'),
            $page,
        );
    }

    /** The same search, for the page after `$previous`; null when `$previous` was the last. */
    public function after(SearchResults $previous): ?self
    {
        $token = $previous->nextToken();

        return $token === null ? null : new self(
            $this->subject,
            $this->action,
            $this->resourceType,
            $this->context,
            ($this->page ?? Page::of())->after($token),
        );
    }

    /**
     * @return array{subject: Subject, action: Action, resource: array{type: string}, context?: object, page?: Page}
     */
    #[\Override]
    public function jsonSerialize(): array
    {
        $search = [
            'subject' => $this->subject,
            'action' => $this->action,
            'resource' => ['type' => $this->resourceType],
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
