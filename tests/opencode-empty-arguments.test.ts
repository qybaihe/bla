import { expect, it } from "vitest";
import { getClientConfigAdapter } from "../src/setup/clients.js";

const adapter = getClientConfigAdapter("opencode");
it("round-trips empty positional arguments in an OpenCode launch command", () => {
  const registration = { command: "node", args: ["server.js", "--label", "", "last"] };
  const content = adapter.upsertServer(null, "bla", registration);
  const result = adapter.readServer(content, "bla");
  expect(result.status).toBe("valid");
  expect(result.entry).toMatchObject(registration);
  expect(result.entry?.args).toEqual(["server.js", "--label", "", "last"]);
});

it.each([[], [""], ["   "], ["node", null], ["node", 123]].map(command => ({ command })))(
  "still rejects invalid command vectors $command", ({ command }) => {
    expect(adapter.readServer(JSON.stringify({ mcp: { bla: { type: "local", command } } })).status).toBe("invalid_entry");
  },
);
