<?php

declare(strict_types=1);

namespace ZanHosting\ZanUtils\_interface;

use BackedEnum;

/**
 * Field vocabulary for a DTO: one string-backed enum per DTO whose case values
 * match the DTO's own declared properties in declaration order. Anything that
 * references a DTO property (schemas, pages, response pointers) uses these
 * cases so each field name is defined once. A table's Column enum matches its Row.
 */
interface Field extends BackedEnum {}
