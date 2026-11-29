<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use Clavia\AuthZen\Action;
use Fig\Http\Message\RequestMethodInterface;
use Psr\Http\Message\ServerRequestInterface;

use function strtoupper;

/**
 * The action an HTTP method stands for on a route, by `RequestMethodInterface` constant:
 * `[RequestMethodInterface::METHOD_GET => 'viewer', RequestMethodInterface::METHOD_PUT => 'editor']`.
 *
 * A method not in the map is refused (`403`), the decision point not asked: a route serving `HEAD` or
 * `OPTIONS` names them too.
 */
final readonly class MethodAction implements ActionResolver
{
    /** @param array<string, Action> $actions by upper-case method */
    private function __construct(private array $actions)
    {
    }

    /**
     * @param array<string, string> $names the action's name by HTTP method
     *
     * @throws \Clavia\AuthZen\Exception\InvalidValue for an empty name
     */
    public static function map(array $names): self
    {
        $actions = [];
        foreach ($names as $method => $name) {
            $actions[strtoupper($method)] = Action::named($name);
        }

        return new self($actions);
    }

    #[\Override]
    public function action(ServerRequestInterface $request): Action
    {
        return $this->actions[strtoupper($request->getMethod())]
            ?? throw new Unresolvable('No action stands for the request\'s method on this route.');
    }
}
