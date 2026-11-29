<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Internal\Values;
use JsonSerializable;

use function array_map;
use function sprintf;

/**
 * Several questions in one request (AuthZEN 1.0 §7.1): defaults for the subject, the action, the
 * resource and the context, the questions, each replacing the defaults it names, and how far to
 * answer them.
 *
 * Every question must end up with a subject, an action and a resource (§7.1.1), which is checked here,
 * before anything is sent. At least one question is required: a batch without any is a single question,
 * which `AuthZenClient::evaluate()` asks.
 */
final readonly class Evaluations implements JsonSerializable
{
    /**
     * @param non-empty-list<PartialEvaluation> $evaluations
     * @param array<string, mixed>              $context
     */
    private function __construct(
        public array $evaluations,
        public ?Subject $subject,
        public ?Action $action,
        public ?Resource $resource,
        public array $context,
        public EvaluationsSemantic $semantic,
    ) {
    }

    /**
     * Whole questions, with no defaults.
     *
     * @param list<Evaluation> $evaluations
     *
     * @throws InvalidValue when there is no question
     */
    public static function of(
        array $evaluations,
        EvaluationsSemantic $semantic = EvaluationsSemantic::ExecuteAll,
    ): self {
        return self::sharing(
            array_map(PartialEvaluation::from(...), $evaluations),
            semantic: $semantic,
        );
    }

    /**
     * Questions sharing defaults: `sharing([…], subject: $ada, resource: $report)`.
     *
     * @param list<PartialEvaluation|Evaluation> $evaluations
     * @param array<string, mixed>               $context
     *
     * @throws InvalidValue when there is no question, or one lacks a subject, an action or a resource
     */
    public static function sharing(
        array $evaluations,
        ?Subject $subject = null,
        ?Action $action = null,
        ?Resource $resource = null,
        array $context = [],
        EvaluationsSemantic $semantic = EvaluationsSemantic::ExecuteAll,
    ): self {
        $questions = [];
        foreach ($evaluations as $position => $evaluation) {
            $question = $evaluation instanceof Evaluation ? PartialEvaluation::from($evaluation) : $evaluation;
            if (
                ($question->subject ?? $subject) === null
                || ($question->action ?? $action) === null
                || ($question->resource ?? $resource) === null
            ) {
                throw new InvalidValue(sprintf(
                    'Evaluation %d has no subject, action or resource, and the batch gives no default for it.',
                    $position,
                ));
            }
            $questions[] = $question;
        }
        if ($questions === []) {
            throw new InvalidValue('A batch needs at least one evaluation.');
        }

        return new self($questions, $subject, $action, $resource, Values::object($context, 'A context'), $semantic);
    }

    /**
     * @return array{
     *     subject?: Subject,
     *     action?: Action,
     *     resource?: Resource,
     *     context?: object,
     *     evaluations: non-empty-list<PartialEvaluation>,
     *     options?: array{evaluations_semantic: string},
     * }
     */
    #[\Override]
    public function jsonSerialize(): array
    {
        $batch = [];
        if ($this->subject !== null) {
            $batch['subject'] = $this->subject;
        }
        if ($this->action !== null) {
            $batch['action'] = $this->action;
        }
        if ($this->resource !== null) {
            $batch['resource'] = $this->resource;
        }
        if ($this->context !== []) {
            $batch['context'] = (object) $this->context;
        }
        $batch['evaluations'] = $this->evaluations;
        if ($this->semantic !== EvaluationsSemantic::ExecuteAll) {
            $batch['options'] = ['evaluations_semantic' => $this->semantic->value];
        }

        return $batch;
    }
}
