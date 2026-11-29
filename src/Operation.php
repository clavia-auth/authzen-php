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
 * The five APIs of AuthZEN 1.0, with the metadata parameter that names each one's endpoint and the
 * path it has by default (§10.1, Table 1).
 */
enum Operation
{
    case Evaluation;
    case Evaluations;
    case SubjectSearch;
    case ResourceSearch;
    case ActionSearch;

    public function metadataParameter(): string
    {
        return match ($this) {
            self::Evaluation => 'access_evaluation_endpoint',
            self::Evaluations => 'access_evaluations_endpoint',
            self::SubjectSearch => 'search_subject_endpoint',
            self::ResourceSearch => 'search_resource_endpoint',
            self::ActionSearch => 'search_action_endpoint',
        };
    }

    public function defaultPath(): string
    {
        return match ($this) {
            self::Evaluation => '/access/v1/evaluation',
            self::Evaluations => '/access/v1/evaluations',
            self::SubjectSearch => '/access/v1/search/subject',
            self::ResourceSearch => '/access/v1/search/resource',
            self::ActionSearch => '/access/v1/search/action',
        };
    }
}
