// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { Segmented } from "./primitives";

afterEach(cleanup);

it("changes the choice without sending the form around it", () => {
  const submit = vi.fn((e: { preventDefault: () => void }) => e.preventDefault());
  const change = vi.fn();
  render(
    <form onSubmit={submit}>
      <Segmented
        label="位置怎么定"
        value="ip"
        onChange={change}
        items={[
          { value: "ip", label: "按 IP" },
          { value: "own", label: "自己选" },
        ]}
      />
    </form>,
  );
  fireEvent.click(screen.getByRole("radio", { name: "自己选" }));
  expect(change).toHaveBeenCalledWith("own");
  expect(submit).not.toHaveBeenCalled();
});
