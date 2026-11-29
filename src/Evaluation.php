<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

use Clavia\AuthZen\Internal\Values;
use JsonSerializable;

/**
 * One question (AuthZEN 1.0 §6.1): may this subject take this action on this resource, in this
 * context?
 *
 * The context carries what the decision point cannot know of the request: the time, the network, a
 * risk score. A decision point may reserve members of its own; Clavia refuses `clavia`, which it fills
 * itself.
 */
final readonly class Evaluation implements JsonSerializable
{
    /** @param array<string, mixed> $context */
    private function __construct(
        public Subject $subject,
        public Action $action,
        public Resource $resource,
        public array $context,
    ) {
    }

    /**
     * @param array<string, mixed> $context
     *
     * @throws Exception\InvalidValue for a context that is not an object
     */
    public static function of(Subject $subject, Action $action, Resource $resource, array $context = []): self
    {
        return new self($subject, $action, $resource, Values::object($context, 'A context'));
    }

    /**
     * @return array{subject: Subject, action: Action, resource: Resource, context?: object}
     */
    #[\Override]
    public function jsonSerialize(): array
    {
        $question = ['subject' => $this->subject, 'action' => $this->action, 'resource' => $this->resource];
        if ($this->context !== []) {
            $question['context'] = (object) $this->context;
        }

        return $question;
    }
}
