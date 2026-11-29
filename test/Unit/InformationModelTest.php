<?php

/**
 * This file is part of clavia-auth/authzen, an AuthZEN client and PSR-15 enforcement middleware.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\AuthZen\Test\Unit;

use Clavia\AuthZen\Action;
use Clavia\AuthZen\Evaluation;
use Clavia\AuthZen\Evaluations;
use Clavia\AuthZen\EvaluationsSemantic;
use Clavia\AuthZen\Exception\InvalidValue;
use Clavia\AuthZen\Internal\Json;
use Clavia\AuthZen\PartialEvaluation;
use Clavia\AuthZen\Resource;
use Clavia\AuthZen\Search\ActionSearch;
use Clavia\AuthZen\Search\Page;
use Clavia\AuthZen\Search\PageInfo;
use Clavia\AuthZen\Search\ResourceSearch;
use Clavia\AuthZen\Search\SearchResults;
use Clavia\AuthZen\Search\SubjectSearch;
use Clavia\AuthZen\Subject;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The information model (AuthZEN 1.0 §5) and the requests built from it, written as the specification's
 * examples write them (§6.1.1, §7.1.1, §8.4.1, §8.5.1, §8.6.1).
 */
final class InformationModelTest extends TestCase
{
    public function testAnEvaluationIsWrittenAsTheSpecificationsExample(): void
    {
        $evaluation = Evaluation::of(
            Subject::of('user', 'alice@example.com'),
            Action::named('can_read'),
            Resource::of('todo', '1'),
            ['time' => '1985-10-26T01:22-07:00'],
        );

        self::assertSame(
            '{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"can_read"},'
            . '"resource":{"type":"todo","id":"1"},"context":{"time":"1985-10-26T01:22-07:00"}}',
            Json::encode($evaluation),
        );
    }

    public function testPropertiesAreAnObjectAndLeftOutWhenThereAreNone(): void
    {
        $subject = Subject::of('user', 'alice@example.com', ['department' => 'Sales', 'tags' => []]);

        self::assertSame(
            '{"type":"user","id":"alice@example.com","properties":{"department":"Sales","tags":[]}}',
            Json::encode($subject),
        );
        self::assertSame('{"name":"can_read"}', Json::encode(Action::named('can_read')));
        self::assertSame('{"type":"todo","id":"1"}', Json::encode(Resource::of('todo', '1')));
    }

    public function testAnEmptyContextIsLeftOut(): void
    {
        $evaluation = Evaluation::of(Subject::of('user', 'a'), Action::named('read'), Resource::of('doc', '1'));

        self::assertArrayNotHasKey('context', $evaluation->jsonSerialize());
    }

    /** @return iterable<string, array{\Closure(): mixed}> */
    public static function invalidValues(): iterable
    {
        yield 'a subject without type' => [static fn() => Subject::of('', 'a')];
        yield 'a subject without identifier' => [static fn() => Subject::of('user', '')];
        yield 'a resource without type' => [static fn() => Resource::of('', '1')];
        yield 'a resource without identifier' => [static fn() => Resource::of('doc', '')];
        yield 'an action without name' => [static fn() => Action::named('')];
        // What the signatures forbid, for callers without static analysis: checked when it runs.
        yield 'properties that are a list' => [
            /** @psalm-suppress InvalidArgument */
            static fn() => Subject::of('user', 'a', ['x', 'y']),
        ];
        yield 'a context that is a list' => [
            /** @psalm-suppress InvalidArgument */
            static fn() => Evaluation::of(Subject::of('user', 'a'), Action::named('r'), Resource::of('d', '1'), ['x']),
        ];
        yield 'a negative page limit' => [static fn() => Page::of(-1)];
        yield 'an empty page token' => [static fn() => Page::of(token: '')];
        yield 'a search for subjects of no type' => [
            static fn() => SubjectSearch::of('', Action::named('r'), Resource::of('d', '1')),
        ];
    }

    /** @param \Closure(): mixed $build */
    #[DataProvider('invalidValues')]
    public function testTheModelRefusesWhatItCannotHold(\Closure $build): void
    {
        $this->expectException(InvalidValue::class);

        $build();
    }

    public function testABatchWritesItsDefaultsOnceAndEachQuestionWhatDiffers(): void
    {
        // AuthZEN 1.0 §7.1.1, the third example: a default action, overridden by the third question.
        $batch = Evaluations::sharing(
            [
                PartialEvaluation::of(resource: Resource::of('document', 'boxcarring.md')),
                PartialEvaluation::of(resource: Resource::of('document', 'subject-search.md')),
                PartialEvaluation::of(
                    action: Action::named('can_edit'),
                    resource: Resource::of('document', 'resource-search.md'),
                ),
            ],
            subject: Subject::of('user', 'alice@example.com'),
            action: Action::named('can_read'),
            context: ['time' => '2024-05-31T15:22-07:00'],
        );

        self::assertSame(
            '{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"can_read"},'
            . '"context":{"time":"2024-05-31T15:22-07:00"},"evaluations":['
            . '{"resource":{"type":"document","id":"boxcarring.md"}},'
            . '{"resource":{"type":"document","id":"subject-search.md"}},'
            . '{"action":{"name":"can_edit"},"resource":{"type":"document","id":"resource-search.md"}}]}',
            Json::encode($batch),
        );
    }

    public function testABatchNamesItsSemanticOnlyWhenItIsNotTheDefault(): void
    {
        $question = Evaluation::of(Subject::of('user', 'a'), Action::named('read'), Resource::of('doc', '1'));

        self::assertArrayNotHasKey('options', Evaluations::of([$question])->jsonSerialize());
        self::assertSame(
            ['evaluations_semantic' => 'deny_on_first_deny'],
            Evaluations::of([$question], EvaluationsSemantic::DenyOnFirstDeny)->jsonSerialize()['options'] ?? null,
        );
    }

    public function testAQuestionOfABatchMayReplaceTheDefaultContextWithAnEmptyOne(): void
    {
        $batch = Evaluations::sharing(
            [PartialEvaluation::of(context: [])],
            subject: Subject::of('user', 'a'),
            action: Action::named('read'),
            resource: Resource::of('doc', '1'),
            context: ['ip' => '192.0.2.1'],
        );

        self::assertStringContainsString('"evaluations":[{"context":{}}]', Json::encode($batch));
    }

    public function testEveryQuestionOfABatchNeedsASubjectAnActionAndAResource(): void
    {
        $this->expectException(InvalidValue::class);
        $this->expectExceptionMessage('Evaluation 1');

        Evaluations::sharing(
            [
                PartialEvaluation::of(resource: Resource::of('doc', '1')),
                PartialEvaluation::of(action: Action::named('read')),
            ],
            subject: Subject::of('user', 'a'),
            action: Action::named('read'),
        );
    }

    public function testABatchNeedsAQuestion(): void
    {
        $this->expectException(InvalidValue::class);

        Evaluations::of([]);
    }

    public function testSearchesNameTheSearchedEntityByItsTypeAlone(): void
    {
        $ada = Subject::of('user', 'alice@example.com');
        $account = Resource::of('account', '123');

        self::assertSame(
            '{"subject":{"type":"user"},"action":{"name":"can_read"},"resource":{"type":"account","id":"123"}}',
            Json::encode(SubjectSearch::of('user', Action::named('can_read'), $account)),
        );
        self::assertSame(
            '{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"can_read"},'
            . '"resource":{"type":"account"},"page":{"limit":2}}',
            Json::encode(ResourceSearch::of($ada, Action::named('can_read'), 'account', page: Page::of(2))),
        );
        self::assertSame(
            '{"subject":{"type":"user","id":"alice@example.com"},"resource":{"type":"account","id":"123"},'
            . '"context":{"time":"2024-10-26T01:22-07:00"}}',
            Json::encode(ActionSearch::of($ada, $account, ['time' => '2024-10-26T01:22-07:00'])),
        );
    }

    public function testTheNextPageIsTheSameSearchWithTheTokenAndTheSameLimit(): void
    {
        $search = SubjectSearch::of('user', Action::named('viewer'), Resource::of('doc', 'q3'), page: Page::of(2));
        $next = $search->after(SearchResults::of([Subject::of('user', 'a')], PageInfo::of('t2', 1)));

        self::assertNotNull($next);
        self::assertSame(['token' => 't2', 'limit' => 2], $next->page?->jsonSerialize());
        self::assertNull($search->after(SearchResults::of([], PageInfo::of(''))), 'An empty token ends the search.');
        self::assertNull($search->after(SearchResults::of([])), 'An answer without a page is the whole set.');
    }
}
