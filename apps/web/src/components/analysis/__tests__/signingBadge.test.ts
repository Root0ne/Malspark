import { describe, expect, it } from "vitest";

import type { SignatureInfo } from "@/types/malware-report";
import { signedWords, signingBadge } from "../identitySection";

function signing(over: Partial<SignatureInfo> = {}): SignatureInfo {
  return {
    is_signed: false,
    signer_subject: null,
    signer_issuer: null,
    signature_valid: null,
    ...over,
  };
}

describe("the signature badge", () => {
  it("says UNSIGNED only where the signing check's entry says so", () => {
    expect(signingBadge(signing({ evidence_id: "ev_0004" }))).toEqual({
      label: "UNSIGNED",
      tone: "unsigned",
    });
  });

  it("says the signature was not checked when no check ran", () => {
    expect(signingBadge(signing())).toEqual({ label: "SIGNATURE NOT CHECKED", tone: "unchecked" });
    expect(signingBadge(null)).toEqual({ label: "SIGNATURE NOT CHECKED", tone: "unchecked" });
    // A check that could not read the file is no "unsigned" either.
    expect(signingBadge(signing({ not_checked: "the archive could not be opened" })).tone).toBe("unchecked");
  });

  it("draws a signed sample signed, and an invalid chain invalid", () => {
    expect(signingBadge(signing({ is_signed: true })).tone).toBe("signed");
    expect(signingBadge(signing({ is_signed: true, signature_valid: false })).tone).toBe("invalid");
    // An unverified chain is not an invalid one.
    expect(signingBadge(signing({ is_signed: true, signature_valid: null })).tone).toBe("signed");
  });

  it("calls a signature verified only where it was", () => {
    expect(signingBadge(signing({ is_signed: true })).label).toBe("PRESENT, NOT VERIFIED");
    expect(signingBadge(signing({ is_signed: true, signature_valid: true })).label).toBe("SIGNED");
    // A report stored before the field was kept has no such key.
    const older = signing({ is_signed: true });
    delete (older as Partial<SignatureInfo>).signature_valid;
    expect(signingBadge(older).label).toBe("PRESENT, NOT VERIFIED");
    expect(signedWords(older)).toBe("Present, not verified");
  });
});

describe("the overview's Signed fact", () => {
  it.each([
    [{}, "Not checked"],
    [{ evidence_id: "ev_0004" }, "No"],
    [{ not_checked: "the archive could not be opened" }, "Not checked: the archive could not be opened"],
    [{ is_signed: true }, "Present, not verified"],
    [{ is_signed: true, signer_subject: "Acme Ltd" }, "Acme Ltd (present, not verified)"],
    [{ is_signed: true, signature_valid: false }, "Present, does not verify"],
    [{ is_signed: true, signature_valid: true }, "Yes"],
    [{ is_signed: true, signature_valid: true, signer_subject: "Acme Ltd" }, "Acme Ltd"],
  ])("says of %o: %s", (over, said) => {
    expect(signedWords(signing(over as Partial<SignatureInfo>))).toBe(said);
  });
});
