import assert from "node:assert/strict";
import test from "node:test";
import businessProfile from "../fixtures/business-profile.json" with { type: "json" };
import platformProfile from "../fixtures/platform-profile.json" with { type: "json" };
import {
  compareSharedCapabilities,
  parseDocument,
  validateDocument,
  validateProfile,
} from "../src/protocol.js";

test("business and platform profiles can omit the optional capabilities registry", () => {
  const business = structuredClone(businessProfile);
  const platform = structuredClone(platformProfile);
  delete business.ucp.capabilities;
  delete platform.ucp.capabilities;
  assert.equal(validateProfile(business).supported, true);
  assert.equal(validateDocument("platformProfile", platform).valid, true);
});

const checkoutExample = {
  ucp: { version: "2026-08-25", capabilities: { "dev.ucp.shopping.checkout": [{ version: "2026-08-25" }] } },
  id: "chk_demo_1",
  line_items: [{
    id: "line-1",
    item: { id: "SKU-1", title: "Trail shell", price: 4200 },
    quantity: 1,
    totals: [{ type: "total", amount: 4200 }],
  }],
  status: "incomplete",
  currency: "USD",
  totals: [{ type: "total", amount: 4200 }],
  links: [{ type: "terms", url: "https://shop.example/terms" }],
};

test("built-in business profile satisfies the pinned UCP profile schema", () => {
  assert.equal(validateProfile(businessProfile).supported, true);
});

test("profile dates must be real calendar dates and web URLs must have a host", () => {
  const badDate = structuredClone(businessProfile);
  badDate.ucp.version = "2026-02-30";
  assert.equal(validateProfile(badDate).valid, false);

  const badUrl = structuredClone(businessProfile);
  badUrl.ucp.capabilities["dev.ucp.shopping.checkout"][0].schema = "https://";
  assert.equal(validateProfile(badUrl).valid, false);
});

test("supported_versions keys use date identifiers", () => {
  const invalid = structuredClone(businessProfile);
  invalid.ucp.supported_versions = { "not-a-date": "https://shop.example/ucp" };
  assert.equal(validateProfile(invalid).valid, false);
});

test("capability overlap is independent of the core profile release and requires every parent", () => {
  const business = {
    ucp: {
      version: "2026-01-23",
      capabilities: {
        "dev.ucp.shopping.parent_a": [{ version: "2026-08-25" }],
        "dev.ucp.shopping.parent_b": [{ version: "2026-08-25" }],
        "dev.ucp.shopping.child": [{ version: "2026-08-25", extends: ["dev.ucp.shopping.parent_a", "dev.ucp.shopping.parent_b"] }],
      },
    },
  };
  const platform = {
    ucp: {
      version: "2026-08-25",
      capabilities: {
        "dev.ucp.shopping.parent_a": [{ version: "2026-08-25" }],
        "dev.ucp.shopping.child": [{ version: "2026-08-25", extends: ["dev.ucp.shopping.parent_a", "dev.ucp.shopping.parent_b"] }],
      },
    },
  };

  assert.deepEqual(compareSharedCapabilities(business, platform).map(({ name }) => name), ["dev.ucp.shopping.parent_a"]);
  assert.ok(compareSharedCapabilities(businessProfile, platformProfile).some(({ name }) => name === "dev.ucp.shopping.fulfillment"));
});

test("checkout create requests omit response-only item fields", () => {
  const valid = { line_items: [{ item: { id: "SKU-1" }, quantity: 1 }] };
  assert.equal(validateDocument("checkoutRequest", valid).valid, true);
  assert.equal(validateDocument("checkoutRequest", { line_items: [{ item: { id: "SKU-1", title: "Trail shell" }, quantity: 1 }] }).valid, false);
});

test("checkout responses require item price and use capability objects", () => {
  assert.equal(validateDocument("checkoutResponse", checkoutExample).valid, true);
  const missingPrice = structuredClone(checkoutExample);
  delete missingPrice.line_items[0].item.price;
  assert.equal(validateDocument("checkoutResponse", missingPrice).valid, false);

  const wrongCapabilities = structuredClone(checkoutExample);
  wrongCapabilities.ucp.capabilities = ["dev.ucp.shopping.checkout"];
  assert.equal(validateDocument("checkoutResponse", wrongCapabilities).valid, false);
});

test("order snapshots require original, active, and fulfilled quantities", () => {
  const order = {
    ucp: { version: "2026-08-25", capabilities: { "dev.ucp.shopping.order": [{ version: "2026-08-25" }] } },
    id: "ord_demo_1",
    checkout_id: "chk_demo_1",
    permalink_url: "https://shop.example/orders/ord_demo_1",
    line_items: [{
      id: "line-1",
      item: { id: "SKU-1", title: "Trail shell", price: 4200 },
      quantity: { original: 1, total: 1, fulfilled: 0 },
      totals: [{ type: "total", amount: 4200 }],
      status: "processing",
    }],
    fulfillment: { expectations: [], events: [] },
    currency: "USD",
    totals: [{ type: "total", amount: 4200 }],
  };
  assert.equal(validateDocument("order", order).valid, true);
  delete order.line_items[0].quantity.original;
  assert.equal(validateDocument("order", order).valid, false);
});


test("pasted JSON has an explicit size limit", () => {
  const tooLarge = JSON.stringify({ line_items: [], note: "x".repeat(256 * 1024) });
  const result = parseDocument(tooLarge, "checkoutRequest");
  assert.equal(result.valid, false);
  assert.match(result.errors[0].message, /256 KiB/);
});
