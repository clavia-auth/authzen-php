<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen;

use Clavia\AuthZen\Exception\AuthZenException;
use Clavia\AuthZen\Search\ActionSearch;
use Clavia\AuthZen\Search\ResourceSearch;
use Clavia\AuthZen\Search\SearchResults;
use Clavia\AuthZen\Search\SubjectSearch;

/**
 * The five APIs of an AuthZEN 1.0 decision point, as a policy enforcement point calls them.
 *
 * Every method gives the decision point's answer or throws: never a decision of its own. Whatever is
 * thrown, nothing was decided, and what was asked for must be refused.
 *
 * `$requestId` is sent as `X-Request-ID` (§10.1.3), and must come back unchanged if the decision point
 * sends one back.
 */
interface AuthZenClient
{
    /**
     * May the subject take the action on the resource? (§6)
     *
     * @throws AuthZenException
     */
    public function evaluate(Evaluation $evaluation, ?string $requestId = null): Decision;

    /**
     * Several questions in one request (§7), answered in the order asked.
     *
     * @throws AuthZenException
     */
    public function evaluations(Evaluations $evaluations, ?string $requestId = null): Decisions;

    /**
     * Who may take the action on the resource? (§8.4) One page.
     *
     * @return SearchResults<Subject>
     *
     * @throws AuthZenException
     */
    public function searchSubjects(SubjectSearch $search, ?string $requestId = null): SearchResults;

    /**
     * What may the subject take the action on? (§8.5) One page.
     *
     * @return SearchResults<Resource>
     *
     * @throws AuthZenException
     */
    public function searchResources(ResourceSearch $search, ?string $requestId = null): SearchResults;

    /**
     * What may the subject do to the resource? (§8.6) One page.
     *
     * @return SearchResults<Action>
     *
     * @throws AuthZenException
     */
    public function searchActions(ActionSearch $search, ?string $requestId = null): SearchResults;
}
