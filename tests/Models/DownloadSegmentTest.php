<?php

namespace EbicsApi\Ebics\Tests\Models;

use EbicsApi\Ebics\Models\DownloadSegment;
use PHPUnit\Framework\TestCase;

/**
 * Unit tests for download segment progression.
 */
final class DownloadSegmentTest extends TestCase
{
    public function testLastSegmentFlagOverridesMissingNumSegments(): void
    {
        $segment = new DownloadSegment();
        $segment->setSegmentNumber(1);
        $segment->setNumSegments(null);
        $segment->setLastSegment(false);

        self::assertFalse($segment->isLastSegmentNumber());
        self::assertSame(2, $segment->getNextSegmentNumber());
        self::assertFalse($segment->isLastNextSegmentNumber());
    }

    public function testLastSegmentFlagStopsTheLoop(): void
    {
        $segment = new DownloadSegment();
        $segment->setSegmentNumber(3);
        $segment->setNumSegments(null);
        $segment->setLastSegment(true);

        self::assertTrue($segment->isLastSegmentNumber());
    }

    public function testMissingSegmentNumberWithExplicitNotLastAdvancesToFirstSegment(): void
    {
        $segment = new DownloadSegment();
        $segment->setSegmentNumber(null);
        $segment->setNumSegments(null);
        $segment->setLastSegment(false);

        self::assertFalse($segment->isLastSegmentNumber());
        self::assertSame(1, $segment->getNextSegmentNumber());
        self::assertFalse($segment->isLastNextSegmentNumber());
    }

    public function testLegacyNumericLogicStillAppliesWhenFlagIsMissing(): void
    {
        $segment = new DownloadSegment();
        $segment->setSegmentNumber(1);
        $segment->setNumSegments(3);

        self::assertFalse($segment->isLastSegmentNumber());
        self::assertSame(2, $segment->getNextSegmentNumber());
        self::assertFalse($segment->isLastNextSegmentNumber());
    }

    public function testLegacyNumericLogicDetectsLastSegment(): void
    {
        $segment = new DownloadSegment();
        $segment->setSegmentNumber(3);
        $segment->setNumSegments(3);

        self::assertTrue($segment->isLastSegmentNumber());
    }
}
