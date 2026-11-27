<?php

namespace EbicsApi\Ebics\Tests\Handlers;

use EbicsApi\Ebics\Handlers\ResponseHandlerV25;
use EbicsApi\Ebics\Models\Http\Response;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

/**
 * Unit tests for reading the lastSegment flag from download responses.
 */
final class ResponseHandlerLastSegmentTest extends TestCase
{
    public function testReadsTrue(): void
    {
        $response = $this->response(' lastSegment="true"');

        self::assertTrue($this->handler()->retrieveH00XLastSegment($response));
    }

    public function testReadsFalse(): void
    {
        $response = $this->response(' lastSegment="false"');

        self::assertFalse($this->handler()->retrieveH00XLastSegment($response));
    }

    public function testReadsMissingAttributeAsNull(): void
    {
        $response = $this->response('');

        self::assertNull($this->handler()->retrieveH00XLastSegment($response));
    }

    public function testReadsMissingSegmentNumberAsNull(): void
    {
        $response = new Response();
        $response->loadXML(
            '<ebicsResponse xmlns="urn:org:ebics:H004"><header><mutable/></header></ebicsResponse>'
        );

        self::assertNull($this->handler()->retrieveH00XLastSegment($response));
    }

    private function handler(): ResponseHandlerV25
    {
        return (new ReflectionClass(ResponseHandlerV25::class))->newInstanceWithoutConstructor();
    }

    private function response(string $attribute): Response
    {
        $response = new Response();
        $response->loadXML(sprintf(
            '<ebicsResponse xmlns="urn:org:ebics:H004"><header><mutable>'
            . '<SegmentNumber%s>1</SegmentNumber>'
            . '</mutable></header></ebicsResponse>',
            $attribute
        ));

        return $response;
    }
}
