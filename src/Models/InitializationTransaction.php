<?php

namespace EbicsApi\Ebics\Models;

use EbicsApi\Ebics\Contracts\InitializationTransactionInterface;

/**
 * Download Transaction represent collection of segments.
 *
 * @license http://www.opensource.org/licenses/mit-license.html  MIT License
 * @author Andrew Svirin
 */
final class InitializationTransaction extends Transaction implements InitializationTransactionInterface
{
    private InitializationSegment $initializationSegment;

    public function getKey(): string
    {
        return $this->getInitializationSegment()->getTransactionKey();
    }

    public function getOrderData(): string
    {
        return $this->getInitializationSegment()->getOrderData();
    }

    public function getInitializationSegment(): InitializationSegment
    {
        return $this->initializationSegment;
    }

    public function setInitializationSegment(InitializationSegment $initializationSegment): void
    {
        $this->initializationSegment = $initializationSegment;
    }
}
