# zanutils

`zanutils` is a collection of focused, general-purpose PHP helpers for common tasks: URL-safe base64 encoding, non-throwing JSON decoding, email and hostname validation, UUIDv7 generation and formatting, URI building, human-readable formatting (byte sizes and UTC timestamps), and enum and DTO marker interfaces. Use it when you want strict, lightweight utilities without pulling in a full framework.

## Installation

```sh
composer require zanhosting/zanutils
```

ZanHosting's PHP libraries are released together under one version number, and libraries that use each other must have the same version. Update them all at once, because Composer can leave a library unchanged when you name only that one:

```sh
composer update "zanhosting/*"
```

Versions follow [Calendar Versioning](https://calver.org) as year, month, and count: `2026.12.0` is the first version of December 2026. Code that works with one version keeps working with every later version of the same year, unless a security fix makes a change unavoidable. Anything marked `@internal` can change in any version.

Requires PHP 8.5 or newer with the extensions `ctype`, `filter`, `json`, and `mbstring`.

## Usage

### Encoding, validation, and JSON

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanUtils\ZanUtils;

$encoded = ZanUtils::base64UrlEncode($bytes);
$decoded = ZanUtils::base64UrlDecode($encoded); // null if invalid

$data = ZanUtils::decodeJsonArray($rawJson); // null on malformed or scalar JSON
$isEmail = ZanUtils::isEmailAddress('user@example.com'); // rejects quoted local parts and IP address domains
$isHost = ZanUtils::isHostname('api.example.com');
```

### UUIDv7

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanUtils\ZanUtils;

$id = ZanUtils::uuidV7();          // 8-4-4-4-12 string
$idHex = ZanUtils::uuidV7Hex();    // 32 lowercase hex digits
$idBytes = ZanUtils::uuidV7Bytes(); // 16 raw bytes
$formatted = ZanUtils::formatUuid($idBytes);

```

### Formatting and URIs

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanUtils\_dto\PointInTime;
use ZanHosting\ZanUtils\ZanUtils;

$now = PointInTime::now();
$date = ZanUtils::utcDate($now);                 // e.g. '2025-11-15'
$minute = ZanUtils::utcTimeToTheMinute($now);    // e.g. '2025-11-15 16:29 UTC'
$ms = ZanUtils::utcTimeToTheMillisecond($now);   // e.g. '2025-11-15 16:29:34.192 UTC'
$weekStart = $now->utcWeekStart();               // Unix second of Monday 00:00 UTC

$size = ZanUtils::formatByteSize(1_572_864);     // '1.50 MiB'
$filename = ZanUtils::safeDownloadFilename('My Report: Q1.pdf');

$uri = ZanUtils::buildUri(
    baseUri: 'https://example.com/api?existing=1',
    extraPath: '/v1/items',
    queryParameters: ['page' => 2],
);
```

## Main components

- `ZanUtils`: Static helpers for base64url, JSON decoding, email and hostname checks, UUIDv7, URI building, and human-readable formatting.
- `_dto\PointInTime`: Value object representing a UTC point in time.
- `EnumHelpers`: Trait adding case-insensitive `tryFromName(mixed $name): ?self` and `fromName(string $name): self` lookup methods to enums.
- `Field`: Marker interface for string-backed enums whose values match a DTO's declared properties.
- `SameInEveryLanguage`: Marker interface for backed enums whose cases expose language-independent labels through `label(): string`.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
