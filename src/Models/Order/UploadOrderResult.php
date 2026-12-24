<?php

namespace EbicsApi\Ebics\Models\Order;

use EbicsApi\Ebics\Contracts\OrderDataInterface;
use EbicsApi\Ebics\Models\UploadTransaction;

/**
 * Order result with extracted data.
 *
 * @license http://www.opensource.org/licenses/mit-license.html  MIT License
 * @author Andrew Svirin
 */
final class UploadOrderResult extends OrderResult
{
    private OrderDataInterface $dataDocument;

    private UploadTransaction $transaction;

    public function setTransaction(UploadTransaction $transaction): void
    {
        $this->transaction = $transaction;
    }

    public function getTransaction(): UploadTransaction
    {
        return $this->transaction;
    }

    public function setDataDocument(OrderDataInterface $document): void
    {
        $this->dataDocument = $document;
    }

    public function getDataDocument(): OrderDataInterface
    {
        return $this->dataDocument;
    }

    /**
     * Bank-assigned order id from the initialization segment, or '' when no
     * transaction has been attached to this result yet or its initialization
     * segment has not been set.
     */
    public function getOrderId(): string
    {
        return isset($this->transaction)
            ? $this->transaction->getOrderId()
            : '';
    }
}
