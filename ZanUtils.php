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
use function htmlspecialchars;
use function http_build_query;
use function intdiv;
use function is_array;
use function is_string;
use function json_decode;
use function ltrim;
use function mb_convert_case;
use function mb_strcut;
use function number_format;
use function ord;
use function pack;
use function preg_replace;
use function preg_replace_callback;
use function print_r;
use function random_bytes;
use function rtrim;
use function sodium_crypto_generichash;
use function sodium_crypto_shorthash;
use function sprintf;
use function str_contains;
use function str_repeat;
use function str_replace;
use function strlen;
use function strtolower;
use function strtr;
use function substr;
use function trim;
use function unpack;
use const ENT_QUOTES;
use const ENT_SUBSTITUTE;
use const FILTER_FLAG_HOSTNAME;
use const FILTER_VALIDATE_DOMAIN;
use const FILTER_VALIDATE_EMAIL;
use const MB_CASE_TITLE;
use const PHP_QUERY_RFC3986;

/**
 * General-purpose helpers for encoding, hashing, IDs, human-readable text,
 * numbers, timestamps, and URIs.
 */
final class ZanUtils
{
    /** Number of seconds in a Unix day. */
    public const int SECONDS_A_DAY = 86_400;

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
     * Returns true if `$address` passes PHP's email validation and does not
     * use a quoted local part. Quoted local parts can smuggle escaped line
     * breaks into mail headers or masquerade as other addresses (for example,
     * `"someone@example.com"@example.net`), so they are rejected everywhere
     * email addresses are validated.
     */
    public static function isEmailAddress(string $address): bool
    {
        return (
            filter_var(
                value: $address,
                filter: FILTER_VALIDATE_EMAIL,
            ) !== false
                && !str_contains(haystack: $address, needle: '"')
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

    /** Computes a keyed 64-bit SipHash of `$value` as an integer. */
    public static function keyedShortHashInt(string $value, string $key): int
    {
        return unpack(
            format: 'J',
            string: sodium_crypto_shorthash(message: $value, key: $key),
        )[1];
    }

    /** Computes a keyed, non-reversible 256-bit BLAKE2b hash of `$value`. */
    public static function keyedHash256(string $value, string $key): string
    {
        return sodium_crypto_generichash(
            message: $value,
            key: $key,
            length: 32,
        );
    }

    /**
     * Converts dashes and underscores to spaces and capitalizes each word
     * (for example, `site_name` becomes `Site Name`).
     */
    public static function toTitleCase(string $text): string
    {
        $spaced = str_replace(search: ['-', '_'], replace: ' ', subject: $text);
        return mb_convert_case(
            string: $spaced,
            mode: MB_CASE_TITLE,
            encoding: 'UTF-8',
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
     * Strips comments and unnecessary whitespace from CSS while preserving
     * quoted strings, spaces around `+` and `-` for `calc()`, and spaces
     * before colons (so descendant selectors like `.card :is(…)` stay valid).
     */
    public static function minifyCss(string $css): string
    {
        $css =
            preg_replace(
                pattern: '#/\*.*?\*/#s',
                replacement: '',
                subject: $css,
            ) ?? $css;

        // Temporarily replace quoted strings so URLs and content values are preserved.
        $strings = [];
        $css =
            preg_replace_callback(
                pattern: '/"(?:\\\\.|[^"\\\\])*"|\'(?:\\\\.|[^\'\\\\])*\'/',
                callback: function (array $match) use (&$strings): string {
                    $placeholder = '___CSS_STR_' . count(value: $strings) . '___';
                    $strings[$placeholder] = $match[0];
                    return $placeholder;
                },
                subject: $css,
            ) ?? $css;

        $css =
            preg_replace(
                pattern: '/\s+/',
                replacement: ' ',
                subject: $css,
            ) ?? $css;
        $css =
            preg_replace(
                pattern: '/\s*([{};,>])\s*/',
                replacement: '$1',
                subject: $css,
            ) ?? $css;
        $css =
            preg_replace(
                pattern: '/:\s+/',
                replacement: ':',
                subject: $css,
            ) ?? $css;
        $css = str_replace(search: ';}', replace: '}', subject: $css);

        return trim(string: strtr($css, $strings));
    }

    /** Formats a 10-digit phone number as `(XXX) XXX-XXXX`, or returns other lengths as plain digits. */
    public static function formatPhoneNumber(int $digits): string
    {
        $text = (string)$digits;
        if (strlen($text) !== 10) {
            return $text;
        }
        return (
            '('
                . substr(string: $text, offset: 0, length: 3)
                . ') '
                . substr(string: $text, offset: 3, length: 3)
                . '-'
                . substr(string: $text, offset: 6, length: 4)
        );
    }

    /**
     * Formats an E.164 phone number stored as digits (country code first).
     * North American numbers (`1` plus 10 digits) become `+1 555-555-0100`;
     * all others become `+` followed by the raw digits.
     */
    public static function formatE164PhoneNumber(int $digits): string
    {
        $text = (string)$digits;
        if (strlen($text) !== 11 || $text[0] !== '1') {
            return "+{$text}";
        }
        return (
            '+1 '
                . substr(string: $text, offset: 1, length: 3)
                . '-'
                . substr(string: $text, offset: 4, length: 3)
                . '-'
                . substr(string: $text, offset: 7, length: 4)
        );
    }

    /** Formats a US ZIP code (or ZIP+4 when `$zip4` is provided); returns an empty string if null. */
    public static function formatZipCode(?int $zip5, ?int $zip4 = null): string
    {
        if ($zip5 === null) {
            return '';
        }
        return $zip4 === null
            ? sprintf('%05d', $zip5)
            : sprintf(
                '%05d-%04d',
                $zip5,
                $zip4,
            );
    }

    /** Formats cents as US dollars (for example, `$1,234.56`), or `'Unknown'` if null. */
    public static function formatUsdCents(?int $cents): string
    {
        if ($cents === null) {
            return 'Unknown';
        }
        return '$' . number_format(num: $cents / 100, decimals: 2);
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
     * @param array<string, mixed> $queryParams
     *
     * @throws InvalidUriException
     */
    public static function buildUri(
        string $baseUri,
        string $extraPath = '',
        array $queryParams = [],
    ): string {
        $uri = new Uri(uri: $baseUri);
        if ($extraPath !== '') {
            $uri = $uri->withPath(
                path: rtrim(string: $uri->getPath(), characters: '/')
                    . '/'
                    . ltrim(string: $extraPath, characters: '/'),
            );
        }
        if ($queryParams !== []) {
            $addedQuery = http_build_query(
                data: $queryParams,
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

    /** Wraps `print_r($value, true)` in an HTML-escaped `<pre>` block. */
    public static function printRAsHtml(mixed $value): string
    {
        $dump = htmlspecialchars(
            string: print_r(value: $value, return: true),
            flags: ENT_QUOTES | ENT_SUBSTITUTE,
            encoding: 'UTF-8',
        );
        return <<<HTML
            <pre class="has-text-left">
                $dump
            </pre>
            HTML;
    }
}
