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
 * One question of a batch, naming only what differs from the batch's defaults (AuthZEN 1.0 §7.1.1):
 * each member given replaces the default, a member left out takes it.
 */
final readonly class PartialEvaluation implements JsonSerializable
{
    /** @param array<string, mixed>|null $context */
    private function __construct(
        public ?Subject $subject,
        public ?Action $action,
        public ?Resource $resource,
        public ?array $context,
    ) {
    }

    /**
     * @param array<string, mixed>|null $context null to take the batch's context
     *
     * @throws Exception\InvalidValue for a context that is not an object
     */
    public static function of(
        ?Subject $subject = null,
        ?Action $action = null,
        ?Resource $resource = null,
        ?array $context = null,
    ): self {
        return new self(
            $subject,
            $action,
            $resource,
            $context === null ? null : Values::object($context, 'A context'),
        );
    }

    /**
     * A whole question as one of a batch. An empty context is taken as none, so the batch's context, if
     * it has one, applies.
     */
    public static function from(Evaluation $evaluation): self
    {
        return new self(
            $evaluation->subject,
            $evaluation->action,
            $evaluation->resource,
            $evaluation->context === [] ? null : $evaluation->context,
        );
    }

    /**
     * @return array{subject?: Subject, action?: Action, resource?: Resource, context?: object}
     */
    #[\Override]
    public function jsonSerialize(): array
    {
        $question = [];
        if ($this->subject !== null) {
            $question['subject'] = $this->subject;
        }
        if ($this->action !== null) {
            $question['action'] = $this->action;
        }
        if ($this->resource !== null) {
            $question['resource'] = $this->resource;
        }
        if ($this->context !== null) {
            $question['context'] = (object) $this->context;
        }

        return $question;
    }
}
