<?php

namespace EbicsApi\Ebics\Tests\Models;

use EbicsApi\Ebics\Factories\TransactionFactory;
use EbicsApi\Ebics\Models\Order\UploadOrderResult;
use PHPUnit\Framework\TestCase;

final class UploadOrderResultTest extends TestCase
{
    public function testGetOrderIdReturnsEmptyStringWhenNoTransactionAttached(): void
    {
        $result = new UploadOrderResult();

        self::assertSame('', $result->getOrderId());
    }

    public function testGetOrderIdReturnsEmptyStringForFreshTransaction(): void
    {
        $result = new UploadOrderResult();
        $result->setTransaction((new TransactionFactory())->createUploadTransaction());

        self::assertSame('', $result->getOrderId());
    }

    public function testGetOrderIdReturnsBankAssignedIdFromInitializationSegment(): void
    {
        $result = new UploadOrderResult();
        $transaction = (new TransactionFactory())->createUploadTransaction();
        $segment = new \EbicsApi\Ebics\Models\UploadSegment();
        $segment->setOrderId('ORDER-123');
        $transaction->setInitialization($segment);
        $result->setTransaction($transaction);

        self::assertSame('ORDER-123', $result->getOrderId());
    }
}