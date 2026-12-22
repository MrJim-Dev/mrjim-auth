import { describe, expect, it } from "vitest";
import { mapIdentity } from "../../src/postgres/repositories/mapping.js";

describe("mapIdentity", () => {
  it("drops legacy identity claims instead of throwing", () => {
    const now = new Date("2024-08-31T11:27:40.949Z");
    const identity = mapIdentity({
      id: "2c945683-b495-4a28-96a2-60a8cf874a36",
      user_id: "ee47a698-9737-4cd8-be5b-ddf6bd5d73a6",
      provider: "google",
      provider_subject: "108688794695564771249",
      email: "person@example.com",
      email_normalized: "person@example.com",
      identity_data: {
        iss: "https://accounts.google.com",
        sub: "108688794695564771249",
        email: "person@example.com",
        first_name: "Pat",
        phone_verified: false,
        email_verified: true,
        picture: "https://example.com/a.png",
      },
      created_at: now,
      updated_at: now,
    } as never);
    expect(identity.identity_data).toEqual({
      sub: "108688794695564771249",
      email: "person@example.com",
      email_verified: true,
      picture: "https://example.com/a.png",
    });
  });
});
