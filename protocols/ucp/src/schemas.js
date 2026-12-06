export const supportedVersion = "2026-08-25";

const version = { type: "string", format: "date", pattern: "^\\d{4}-\\d{2}-\\d{2}$" };
const httpsUrl = { type: "string", format: "https-url" };
const nonEmptyString = { type: "string", minLength: 1 };

function discoverySchema(role) {
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: `https://protocoldev.local/ucp/${supportedVersion}/${role}-profile.schema.json`,
    $ref: `https://ucp.dev/schemas/profile.json#/$defs/${role}_schema`,
    properties: {
      ucp: {
        properties: {
          version,
          supported_versions: { propertyNames: version },
        },
      },
    },
  };
}

export const profileSchema = discoverySchema("business");
export const platformProfileSchema = discoverySchema("platform");

const itemRequest = {
  type: "object",
  required: ["id"],
  properties: {
    id: nonEmptyString,
    quantity_unit: { type: "object" },
    unit_price: { type: "object" },
  },
  not: {
    anyOf: [
      { required: ["title"] },
      { required: ["price"] },
      { required: ["image_url"] },
    ],
  },
  additionalProperties: true,
};

const itemResponse = {
  type: "object",
  required: ["id", "title", "price"],
  properties: {
    id: nonEmptyString,
    title: nonEmptyString,
    price: { type: "integer", minimum: 0 },
    quantity_unit: { type: "object" },
    unit_price: { type: "object" },
    image_url: httpsUrl,
  },
  additionalProperties: true,
};

const total = {
  type: "object",
  required: ["type", "amount"],
  properties: {
    type: nonEmptyString,
    amount: { type: "integer" },
  },
  additionalProperties: true,
};

const requestLineItem = {
  type: "object",
  required: ["item", "quantity"],
  properties: {
    id: nonEmptyString,
    item: itemRequest,
    quantity: { type: "integer", minimum: 1 },
    parent_id: nonEmptyString,
  },
  additionalProperties: true,
};

const checkoutResponseLineItem = {
  type: "object",
  required: ["id", "item", "quantity", "totals"],
  properties: {
    id: nonEmptyString,
    item: itemResponse,
    quantity: { type: "integer", minimum: 1 },
    totals: { type: "array", minItems: 1, items: total },
    parent_id: nonEmptyString,
  },
  additionalProperties: true,
};

const orderLineItem = {
  type: "object",
  required: ["id", "item", "quantity", "totals", "status"],
  properties: {
    id: nonEmptyString,
    item: itemResponse,
    quantity: {
      type: "object",
      required: ["original", "total", "fulfilled"],
      properties: {
        original: { type: "integer", minimum: 0 },
        total: { type: "integer", minimum: 0 },
        fulfilled: { type: "integer", minimum: 0 },
      },
      additionalProperties: true,
    },
    totals: { type: "array", minItems: 1, items: total },
    status: { type: "string", enum: ["processing", "partial", "fulfilled", "removed"] },
    parent_id: nonEmptyString,
  },
  additionalProperties: true,
};

const responseCapability = {
  type: "object",
  required: ["version"],
  properties: {
    version,
    spec: httpsUrl,
    schema: httpsUrl,
    id: nonEmptyString,
  },
  additionalProperties: true,
};

const ucpResponse = {
  type: "object",
  required: ["version", "capabilities"],
  properties: {
    version,
    capabilities: {
      type: "object",
      minProperties: 1,
      additionalProperties: { type: "array", minItems: 1, items: responseCapability },
    },
    payment_handlers: { type: "object" },
    map_order: { type: "object" },
  },
  additionalProperties: true,
};

const orderConfirmation = {
  type: "object",
  required: ["id", "permalink_url"],
  properties: {
    id: nonEmptyString,
    label: { type: "string" },
    permalink_url: httpsUrl,
  },
  additionalProperties: true,
};

export const checkoutRequestSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://protocoldev.local/ucp/2026-08-25/checkout-request.schema.json",
  type: "object",
  required: ["line_items"],
  properties: {
    line_items: { type: "array", minItems: 1, items: requestLineItem },
    buyer: { type: "object" },
    context: { type: "object" },
    signals: { type: "object" },
    attribution: { type: "object" },
  },
  additionalProperties: true,
};

export const checkoutResponseSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://protocoldev.local/ucp/2026-08-25/checkout-response.schema.json",
  type: "object",
  required: ["ucp", "id", "line_items", "status", "currency", "totals", "links"],
  properties: {
    ucp: ucpResponse,
    id: nonEmptyString,
    line_items: { type: "array", minItems: 1, items: checkoutResponseLineItem },
    status: {
      type: "string",
      enum: ["incomplete", "requires_escalation", "ready_for_complete", "complete_in_progress", "completed", "canceled"],
    },
    currency: { type: "string", pattern: "^[A-Z]{3}$" },
    totals: { type: "array", minItems: 1, items: total },
    links: { type: "array", minItems: 1, items: { type: "object", required: ["type", "url"], properties: { type: nonEmptyString, url: httpsUrl }, additionalProperties: true } },
    messages: { type: "array", items: { type: "object" } },
    payment: { type: "object" },
    order: orderConfirmation,
    continue_url: httpsUrl,
  },
  if: { properties: { status: { const: "requires_escalation" } }, required: ["status"] },
  then: { required: ["continue_url"] },
  additionalProperties: true,
};

export const orderSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://protocoldev.local/ucp/2026-08-25/order.schema.json",
  type: "object",
  required: ["ucp", "id", "checkout_id", "permalink_url", "line_items", "fulfillment", "currency", "totals"],
  properties: {
    ucp: ucpResponse,
    id: nonEmptyString,
    label: { type: "string" },
    checkout_id: nonEmptyString,
    permalink_url: httpsUrl,
    line_items: { type: "array", minItems: 1, items: orderLineItem },
    fulfillment: {
      type: "object",
      properties: {
        expectations: { type: "array", items: { type: "object" } },
        events: { type: "array", items: { type: "object" } },
      },
      additionalProperties: true,
    },
    adjustments: { type: "array", items: { type: "object" } },
    currency: { type: "string", pattern: "^[A-Z]{3}$" },
    totals: { type: "array", minItems: 1, items: total },
    policies: { type: "array", items: { type: "object" } },
    messages: { type: "array", items: { type: "object" } },
  },
  additionalProperties: true,
};

export const schemaOptions = {
  profile: { label: "Business profile", schema: profileSchema },
  platformProfile: { label: "Platform profile", schema: platformProfileSchema },
  checkoutRequest: { label: "Checkout request · core", schema: checkoutRequestSchema },
  checkoutResponse: { label: "Checkout response · core", schema: checkoutResponseSchema },
  order: { label: "Order response · core", schema: orderSchema },
};
