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
 * The general helpers, all in one place: encoding, hashing and IDs,
 * text, numbers and times as people read them, and URIs.
 */
final class ZanUtils
{
    /** The seconds in a day, as Unix time counts them. */
    public const int SECONDS_A_DAY = 86_400;

    /** Bytes as URL-safe base64 without padding (RFC 4648 §5). */
    public static function base64UrlEncode(string $data): string
    {
        return rtrim(
            string: strtr(base64_encode($data), '+/', '-_'),
            characters: '=',
        );
    }

    /**
     * URL-safe base64, padded or not, back to bytes; null when it is not
     * base64url.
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
     * JSON text as a PHP array when it is a JSON object or list; null for
     * anything else: malformed, a bare value, or nested deeper than
     * `$depth`. It never throws, so text from outside, which may be
     * anything, comes back as an answer.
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
     * Whether `$address` is an e-mail address we take: one PHP's check
     * passes whose local part is not quoted. PHP allows a quoted local
     * part, which can carry an escaped line break into a mail header or
     * read like another address ("someone@example.com"@example.net), and
     * no mailbox we send to or sign for needs one. Every place that asks
     * whether a value is an e-mail address asks here.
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
     * Whether `$name` is a hostname: letters, digits and hyphens in labels
     * of 1 to 63, no label starting or ending with a hyphen, at most 253
     * in all (a last dot allowed). A longer name is refused before its
     * characters are read.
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

    /** A keyed 64-bit hash of `$value` (SipHash), as an integer. */
    public static function keyedShortHashInt(string $value, string $key): int
    {
        return unpack(
            format: 'J',
            string: sodium_crypto_shorthash(message: $value, key: $key),
        )[1];
    }

    /** A keyed, non-reversible 256-bit fingerprint of `$value` (BLAKE2b). */
    public static function keyedHash256(string $value, string $key): string
    {
        return sodium_crypto_generichash(
            message: $value,
            key: $key,
            length: 32,
        );
    }

    /**
     * Text with dashes and underscores made spaces, each word capitalized:
     * `site_name` reads Site Name.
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
     * A name made safe to save a download under: whitespace becomes
     * underscores, characters a file system reserves are dropped, and it
     * is cut to `$maxBytes` without splitting a character; `$fallback`
     * when nothing is left.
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
        // Leading and trailing dots and underscores trip up some systems' saving.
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
     * A new UUIDv7 (RFC 9562) as its 16 bytes: 48 bits of Unix
     * milliseconds, the version, 12 bits of the millisecond's fraction
     * from the microseconds (the RFC's method 3), the variant, and 62
     * random bits. Ordered by time, and unique across machines that share
     * nothing.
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

    /** A new UUIDv7 as 32 lowercase hex digits, which sort by time. */
    public static function uuidV7Hex(): string
    {
        return bin2hex(string: self::uuidV7Bytes());
    }

    /** A new UUIDv7 in its usual text form, 8-4-4-4-12, which sorts by time. */
    public static function uuidV7(): string
    {
        return self::formatUuid(value: self::uuidV7Bytes());
    }

    /**
     * A UUID in its usual text form (8-4-4-4-12, lowercase), from its 16
     * bytes or its hex with or without dashes; the nil UUID for anything
     * else.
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
     * CSS with its comments and needless whitespace removed; quoted
     * strings stay exactly as written, and spaces around + and - stay
     * for calc(). A space before a colon stays: in a selector it is the
     * descendant combinator before a pseudo-class (`.card :is(…)`), which
     * removing would make a different selector.
     */
    public static function minifyCss(string $css): string
    {
        $css =
            preg_replace(
                pattern: '#/\*.*?\*/#s',
                replacement: '',
                subject: $css,
            ) ?? $css;

        // Quoted strings are set aside, so URLs and content values stay intact.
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

    /** A 10-digit phone number as (XXX) XXX-XXXX; any other as its digits. */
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
     * A phone number held as its E.164 digits, country code first, as a
     * person reads it: a number of the North American plan (country code
     * 1 and ten digits) as +1 555-555-0100, any other as + and its digits,
     * since where another country's groups break needs that country's plan.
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

    /** A US ZIP code, ZIP+4 when the four are given; empty without one. */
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

    /** An amount in cents as dollars, $1,234.56; Unknown without one. */
    public static function formatUsdCents(?int $cents): string
    {
        if ($cents === null) {
            return 'Unknown';
        }
        return '$' . number_format(num: $cents / 100, decimals: 2);
    }

    /**
     * A size in bytes in binary units, 1.23 MiB: two decimals under 10,
     * one under 100, none above, and whole bytes as they are, always in
     * English, for logs. Format a size in the reader's language in the
     * application layer.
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
     * The day in UTC, written the same in every language.
     *
     * @return string Like '2025-11-15'
     */
    public static function utcDate(PointInTime $pointInTime): string
    {
        return gmdate(format: 'Y-m-d', timestamp: $pointInTime->unixSeconds());
    }

    /**
     * The moment in UTC to the minute, written the same in every language.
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
     * The moment in UTC to the millisecond, written the same in every
     * language.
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
     * `$baseUri` with a path segment added and query parameters after its
     * own query, which is kept byte for byte, as an OAuth redirect URI's
     * must be (RFC 6749 §3.1.2). Slashes where the paths meet are made
     * one; the port stays. Nothing given is re-encoded.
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

    /** print_r's dump of `$value`, in a pre block for a page. */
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
