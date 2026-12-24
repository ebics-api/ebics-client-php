<?php

namespace EbicsApi\Ebics\Exceptions;

use EbicsApi\Ebics\Contracts\EbicsResponseExceptionInterface;
use EbicsApi\Ebics\Models\Http\Request;
use EbicsApi\Ebics\Models\Http\Response;

/**
 * EbicsResponseException abstract class representation.
 *
 * @license http://www.opensource.org/licenses/mit-license.html  MIT License
 * @author Andrew Svirin
 */
abstract class EbicsResponseException extends EbicsException implements EbicsResponseExceptionInterface
{
    private string $responseCode;
    private ?Request $request = null;
    private ?Response $response = null;
    private ?string $meaning;

    /**
     * EbicsResponseException constructor.
     *
     * @param string $responseCode
     * @param string|null $responseMessage
     * @param string|null $meaning
     */
    public function __construct(string $responseCode, ?string $responseMessage, ?string $meaning = null)
    {
        $message = $responseMessage ?: $meaning;

        parent::__construct((string)$message, (int)$responseCode);

        $this->responseCode = $responseCode;
        $this->meaning = $meaning;
    }

    public function getRequest(): ?Request
    {
        return $this->request;
    }

    public function getResponse(): ?Response
    {
        return $this->response;
    }

    public function getMeaning(): ?string
    {
        return $this->meaning;
    }

    public function getResponseCode(): string
    {
        return $this->responseCode;
    }

    public function setRequest(Request $request): void
    {
        $this->request = $request;
    }

    public function setResponse(Response $response): void
    {
        $this->response = $response;
    }
}
