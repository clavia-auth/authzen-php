<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Middleware;

use Clavia\AuthZen\Resource;
use Psr\Http\Message\ServerRequestInterface;

use function is_int;
use function is_string;
use function sprintf;

/**
 * A resource of a fixed type whose identifier is a request attribute, as routers leave a route's
 * parameters (Mezzio, Slim): `new AttributeResource('document', 'id')` for `/documents/{id}`.
 *
 * Put the middleware after routing, so that the attribute is there. A request without it is refused
 * (`403`), the decision point not asked.
 */
final readonly class AttributeResource implements ResourceResolver
{
    public function __construct(private string $type, private string $attribute = 'id')
    {
    }

    #[\Override]
    public function resource(ServerRequestInterface $request): Resource
    {
        $id = $request->getAttribute($this->attribute);
        if (is_int($id)) {
            $id = (string) $id;
        }
        if (!is_string($id) || $id === '') {
            throw new Unresolvable(sprintf(
                'The request has no "%s" attribute to identify the resource.',
                $this->attribute,
            ));
        }

        return Resource::of($this->type, $id);
    }
}
