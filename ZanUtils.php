<?php

declare(strict_types=1);

namespace ZanHosting\ZanUtils;

use InvalidArgumentException;
use Uri\InvalidUriException;
use Uri\Rfc3986\Uri;
use ZanHosting\ZanUtils\_dto\PointInTime;
use function base64_decode;
use function base64_encode;
use function bin2hex;
use function chr;
use function count;
use function ctype_xdigit;
use function filter_var;
use function gettimeofday;
use function gmdate;
use function http_build_query;
use function intdiv;
use function is_array;
use function is_string;
use function json_decode;
use function ltrim;
use function mb_strcut;
use function ord;
use function pack;
use function preg_replace;
use function random_bytes;
use function rtrim;
use function sprintf;
use function str_contains;
use function str_ends_with;
use function str_repeat;
use function str_replace;
use function strlen;
use function strtolower;
use function strtr;
use function substr;
use function trim;
use const FILTER_FLAG_HOSTNAME;
use const FILTER_VALIDATE_DOMAIN;
use const FILTER_VALIDATE_EMAIL;
use const PHP_QUERY_RFC3986;

/**
 * General-purpose helpers for encoding, hashing, IDs, human-readable text,
 * numbers, timestamps, and URIs.
 */
final class ZanUtils
{
    /** Encodes bytes as unpadded URL-safe base64 (RFC 4648 §5). */
    public static function base64UrlEncode(string $data): string
    {
        return rtrim(
            string: strtr(base64_encode($data), '+/', '-_'),
            characters: '=',
        );
    }

    /**
     * Decodes URL-safe base64 (padded or unpadded) to bytes, or returns null
     * if the input is not valid base64url.
     */
    public static function base64UrlDecode(string $data): ?string
    {
        $padded = strtr($data, '-_', '+/');
        $padLength = (4 - (strlen($padded) % 4)) % 4;
        $bytes = base64_decode(
            string: $padded . str_repeat(string: '=', times: $padLength),
            strict: true,
        );
        return $bytes === false ? null : $bytes;
    }

    /**
     * Decodes a JSON object or array into a PHP array, returning null for
     * malformed JSON, scalar values, or nesting deeper than `$depth`. Never throws.
     *
     * @param positive-int $depth
     *
     * @return array<array-key, mixed>|null
     */
    public static function decodeJsonArray(
        string $json,
        int $depth = 512,
    ): ?array {
        $value = json_decode(json: $json, associative: true, depth: $depth);
        return is_array(value: $value) ? $value : null;
    }

    /**
     * Returns true if `$address` passes PHP's email validation, does not use
     * a quoted local part and has a domain name after the `@`, not an IP
     * address in square brackets (`user@[192.0.2.1]`). Quoted local parts
     * can smuggle escaped line breaks into mail headers or masquerade as
     * other addresses (for example, `"someone@example.com"@example.net`),
     * and only a script writes an IP address there, so both are rejected
     * everywhere email addresses are validated.
     */
    public static function isEmailAddress(string $address): bool
    {
        return (
            filter_var(
                value: $address,
                filter: FILTER_VALIDATE_EMAIL,
            ) !== false
                && !str_contains(haystack: $address, needle: '"')
                && !str_ends_with(haystack: $address, needle: ']')
        );
    }

    /**
     * Returns true if `$name` is a valid hostname: labels of 1–63 ASCII
     * letters, digits, or hyphens (not starting or ending with a hyphen),
     * totaling at most 253 characters (optional trailing dot allowed).
     */
    public static function isHostname(string $name): bool
    {
        return (
            filter_var(
                value: $name,
                filter: FILTER_VALIDATE_DOMAIN,
                options: FILTER_FLAG_HOSTNAME,
            ) !== false
        );
    }

    /**
     * Sanitizes a filename for downloads: replaces whitespace with underscores,
     * strips filesystem-reserved characters, and truncates to `$maxBytes` on a
     * valid UTF-8 boundary. Returns `$fallback` if nothing remains.
     */
    public static function safeDownloadFilename(
        string $name,
        string $fallback = 'download',
        int $maxBytes = 250,
    ): string {
        if ($maxBytes < 1) {
            throw new InvalidArgumentException(
                message: 'maxBytes must be at least 1.',
            );
        }
        $clean =
            preg_replace(
                pattern: '/\s+/u',
                replacement: '_',
                subject: $name,
            ) ?? '';
        $clean =
            preg_replace(
                pattern: '/[\\\\\/:*?"<>|\x00-\x1F\x7F]/u',
                replacement: '',
                subject: $clean,
            ) ?? '';
        // Leading and trailing dots and underscores cause trouble when saving on some systems.
        $clean = trim(string: $clean, characters: ' ._');
        if ($clean === '') {
            return $fallback;
        }
        return mb_strcut(
            string: $clean,
            start: 0,
            length: $maxBytes,
            encoding: 'UTF-8',
        );
    }

    /**
     * Generates a 16-byte UUIDv7 (RFC 9562): 48 bits of Unix milliseconds,
     * version nibble, 12 sub-millisecond bits from microseconds (RFC method 3),
     * variant bits, and 62 random bits. Time-ordered and safe to generate
     * independently across machines.
     */
    public static function uuidV7Bytes(): string
    {
        ['sec' => $seconds, 'usec' => $microseconds] = gettimeofday();
        $milliseconds = ($seconds * 1000) + intdiv($microseconds, 1000);
        $fraction = intdiv(($microseconds % 1000) * 4096, 1000);
        $random = random_bytes(length: 8);
        $random[0] = chr((ord($random[0]) & 0x3F) | 0x80);
        return (
            substr(string: pack('J', $milliseconds), offset: 2)
                . pack(
                    'n',
                    0x7000 | $fraction,
                )
                . $random
        );
    }

    /** Generates a time-ordered UUIDv7 as 32 lowercase hex characters. */
    public static function uuidV7Hex(): string
    {
        return bin2hex(string: self::uuidV7Bytes());
    }

    /** Generates a time-ordered UUIDv7 in standard 8-4-4-4-12 hyphenated form. */
    public static function uuidV7(): string
    {
        return self::formatUuid(value: self::uuidV7Bytes());
    }

    /**
     * Formats a 16-byte binary UUID or 32-hex-digit string (with or without
     * dashes) as lowercase 8-4-4-4-12 text. Returns the nil UUID for invalid input.
     */
    public static function formatUuid(mixed $value): string
    {
        $nilUuid = '00000000-0000-0000-0000-000000000000';
        if (!is_string(value: $value)) {
            return $nilUuid;
        }
        if (strlen($value) === 16) {
            $hex = bin2hex(string: $value);
        } else {
            $hex = strtolower(
                string: str_replace(search: '-', replace: '', subject: $value),
            );
            if (strlen($hex) !== 32 || !ctype_xdigit(text: $hex)) {
                return $nilUuid;
            }
        }
        return sprintf(
            '%s-%s-%s-%s-%s',
            substr(string: $hex, offset: 0, length: 8),
            substr(string: $hex, offset: 8, length: 4),
            substr(string: $hex, offset: 12, length: 4),
            substr(string: $hex, offset: 16, length: 4),
            substr(string: $hex, offset: 20),
        );
    }

    /**
     * Formats a byte count in binary units (for example, `1.23 MiB`): two
     * decimals below 10, one below 100, none at 100 or above, and whole bytes
     * as integers. Always formatted in English for logs; format user-facing
     * sizes in the application layer.
     */
    public static function formatByteSize(int|float $bytes): string
    {
        if ($bytes < 0) {
            throw new InvalidArgumentException(
                message: 'Bytes cannot be negative.',
            );
        }
        $units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB', 'ZiB', 'YiB'];
        $index = 0;
        $value = (float)$bytes;
        while ($value >= 1024.0 && $index < count(value: $units) - 1) {
            $value /= 1024.0;
            $index++;
        }
        $precision = 0;
        if ($index > 0) {
            $precision = match (true) {
                $value < 10 => 2,
                $value < 100 => 1,
                default => 0,
            };
        }
        return sprintf('%.' . $precision . 'f %s', $value, $units[$index]);
    }

    /**
     * Formats the UTC date in a locale-independent form.
     *
     * @return string Like '2025-11-15'
     */
    public static function utcDate(PointInTime $pointInTime): string
    {
        return gmdate(format: 'Y-m-d', timestamp: $pointInTime->unixSeconds());
    }

    /**
     * Formats the UTC timestamp to minute precision in a locale-independent form.
     *
     * @return string Like '2025-11-15 16:29 UTC'
     */
    public static function utcTimeToTheMinute(PointInTime $pointInTime): string
    {
        return (
            gmdate(
                format: 'Y-m-d H:i',
                timestamp: $pointInTime->unixSeconds(),
            ) . ' UTC'
        );
    }

    /**
     * Formats the UTC timestamp to millisecond precision in a locale-independent form.
     *
     * @return string Like '2025-11-15 16:29:34.192 UTC'
     */
    public static function utcTimeToTheMillisecond(
        PointInTime $pointInTime,
    ): string {
        $seconds = $pointInTime->unixSeconds();
        return (
            gmdate(format: 'Y-m-d H:i:s', timestamp: $seconds)
                . sprintf(
                    '.%03d UTC',
                    $pointInTime->unixMilliseconds() - ($seconds * 1000),
                )
        );
    }

    /**
     * Appends an optional path segment and query parameters to `$baseUri`,
     * preserving the existing query string byte for byte (as required for
     * OAuth redirect URIs in RFC 6749 §3.1.2). Collapses slashes at the join
     * point and preserves the port.
     *
     * @param array<string, mixed> $queryParameters
     *
     * @throws InvalidUriException
     */
    public static function buildUri(
        string $baseUri,
        string $extraPath = '',
        array $queryParameters = [],
    ): string {
        $uri = new Uri(uri: $baseUri);
        if ($extraPath !== '') {
            $uri = $uri->withPath(
                path: rtrim(string: $uri->getPath(), characters: '/')
                    . '/'
                    . ltrim(string: $extraPath, characters: '/'),
            );
        }
        if ($queryParameters !== []) {
            $addedQuery = http_build_query(
                data: $queryParameters,
                arg_separator: '&',
                encoding_type: PHP_QUERY_RFC3986,
            );
            $existingQuery = $uri->getRawQuery();
            $uri = $uri->withQuery(
                query: $existingQuery === null || $existingQuery === ''
                    ? $addedQuery
                    : $existingQuery . '&' . $addedQuery,
            );
        }
        return $uri->toRawString();
    }
}
