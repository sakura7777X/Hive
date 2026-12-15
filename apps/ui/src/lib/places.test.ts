import { expect, it } from "vitest";
import { findPlaces, placeName, toHint } from "./places";

it("names what the desk looked up after the nearest city", () => {
  expect(placeName({ label: "Sydney, AU", lat_milli: -33868, lon_milli: 151207, auto: true })).toBe("悉尼，澳大利亚");
  // Nothing on the list is near: keep the desk's own words.
  expect(placeName({ label: "Alice Springs, AU", lat_milli: -23698, lon_milli: 133881, auto: true })).toBe("Alice Springs, AU");
});

it("leaves the owner's own words alone", () => {
  expect(placeName({ label: "家里", lat_milli: 35680, lon_milli: 139690 })).toBe("家里");
});

it("finds cities before countries", () => {
  expect(findPlaces("新加坡")[0].name).toBe("新加坡");
  expect(toHint(findPlaces("新加坡")[0]).label).toBe("新加坡");
  expect(findPlaces("日本").map((p) => p.country)).toContain("日本");
  expect(findPlaces("  ")).toEqual([]);
});
