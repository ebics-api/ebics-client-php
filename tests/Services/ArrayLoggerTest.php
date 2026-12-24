<?php

namespace EbicsApi\Ebics\Tests\Services;

use EbicsApi\Ebics\Services\ArrayLogger;
use PHPUnit\Framework\TestCase;

final class ArrayLoggerTest extends TestCase
{
    public function testLogStoresRecordWithLevelMessageAndContext(): void
    {
        $logger = new ArrayLogger();
        $logger->log('info', 'hello', ['k' => 'v']);

        $records = $logger->getRecords();
        self::assertCount(1, $records);
        self::assertSame('info', $records[0]['level']);
        self::assertSame('hello', $records[0]['message']);
        self::assertSame(['k' => 'v'], $records[0]['context']);
    }

    public function testConvenienceMethodsDelegateToLog(): void
    {
        $logger = new ArrayLogger();
        $logger->error('e');
        $logger->warning('w');
        $logger->info('i');

        self::assertCount(3, $logger->getRecords());
        self::assertCount(1, $logger->recordsByLevel('error'));
        self::assertCount(1, $logger->recordsByLevel('warning'));
        self::assertCount(1, $logger->recordsByLevel('info'));
    }

    public function testClearRemovesAllRecords(): void
    {
        $logger = new ArrayLogger();
        $logger->info('x');
        $logger->clear();

        self::assertSame([], $logger->getRecords());
    }

    public function testRecordsByLevelReturnsEmptyForUnknownLevel(): void
    {
        $logger = new ArrayLogger();
        $logger->info('x');

        self::assertSame([], $logger->recordsByLevel('debug'));
    }
}