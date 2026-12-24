<?php

namespace EbicsApi\Ebics\Models;

/**
 * Segment item.
 *
 * @license http://www.opensource.org/licenses/mit-license.html  MIT License
 * @author Andrew Svirin
 */
final class DownloadSegment extends Segment
{
    private string $transactionId;
    private ?string $transactionPhase = null;
    private string $transactionKey;
    private ?int $segmentNumber = null;
    private ?int $numSegments = null;
    private string $orderData;
    private ?bool $lastSegment = null;

    public function getTransactionId(): string
    {
        return $this->transactionId;
    }

    public function setTransactionId(?string $id): void
    {
        $this->transactionId = $id;
    }

    public function getTransactionPhase(): ?string
    {
        return $this->transactionPhase;
    }

    public function setTransactionPhase(?string $phase): void
    {
        $this->transactionPhase = $phase;
    }

    public function getTransactionKey(): string
    {
        return $this->transactionKey;
    }

    public function setTransactionKey(string $transactionKey): void
    {
        $this->transactionKey = $transactionKey;
    }

    public function getSegmentNumber(): ?int
    {
        return $this->segmentNumber;
    }

    public function setSegmentNumber(?int $segmentNumber): void
    {
        $this->segmentNumber = $segmentNumber;
    }

    public function getNumSegments(): ?int
    {
        return $this->numSegments;
    }

    public function setNumSegments(?int $numSegments): void
    {
        $this->numSegments = $numSegments;
    }

    /**
     * Whether the response explicitly marked this segment as the last one.
     * Null when the bank did not provide the lastSegment attribute.
     */
    public function isLastSegment(): ?bool
    {
        return $this->lastSegment;
    }

    public function setLastSegment(?bool $lastSegment): void
    {
        $this->lastSegment = $lastSegment;
    }

    public function getOrderData(): string
    {
        return $this->orderData;
    }

    public function setOrderData(string $orderData): void
    {
        $this->orderData = $orderData;
    }

    public function isLastSegmentNumber(): bool
    {
        // NumSegments is optional in the EBICS response schema. The
        // lastSegment attribute is required (H004/H005) and is the reliable
        // signal when the total count is missing.
        if (null !== $this->lastSegment) {
            return $this->lastSegment;
        }

        return empty($this->segmentNumber) || ($this->segmentNumber >= $this->numSegments);
    }

    public function getNextSegmentNumber(): int
    {
        if ($this->isLastSegmentNumber()) {
            throw new \RuntimeException('There is a last segment');
        }

        return ($this->segmentNumber ?? 0) + 1;
    }

    public function isLastNextSegmentNumber(): bool
    {
        if ($this->isLastSegmentNumber()) {
            throw new \RuntimeException('There is a last segment');
        }

        // The total is unknown when the bank only sends the lastSegment flag.
        // Never mark the next request as final in that case.
        if (false === $this->lastSegment) {
            return false;
        }

        $nextSegment = ($this->segmentNumber ?? 0) + 1;

        return $nextSegment >= $this->numSegments;
    }
}
