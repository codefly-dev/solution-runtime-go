import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { signOut, useSession } from "./session";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("surfaces the edge's refusal when a session lookup is forbidden", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ error: "installation unavailable" }, { status: 403 })));
  const { result } = renderHook(useSession);
  await waitFor(() => expect(result.current).toEqual({ status: "error", reason: "Error: installation unavailable" }));
});

it("preserves an unsuccessful sign-out", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ error: "edge unavailable" }, { status: 503 })));
  await expect(signOut()).rejects.toThrow("edge unavailable");
});
